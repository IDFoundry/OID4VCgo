import XCTest
@testable import OID4VCWallet

final class GattServerDispatchTests: XCTestCase {
    func testTwoPeersShareTheServer() {
        let dispatch = GattServerDispatch<Int, String>(state: "state", data: "data")
        var peer: Int?
        var candidates: [Int] = []
        var messages: [Data] = []
        var ends = 0
        func write(_ from: Int, _ characteristic: String, _ bytes: UInt8...) {
            dispatch.write(peer: peer, from: from, characteristic: characteristic, value: Data(bytes),
                           candidate: { candidates.append(from) }, message: { messages.append($0) }, fail: { _ in ends += 1 })
        }
        func disconnect(_ from: Int) {
            dispatch.disconnect(peer: peer, from: from, candidate: { candidates.removeAll { $0 == from } }, committed: { ends += 1 })
        }
        write(1, "state", 1)
        write(2, "state", 1)
        XCTAssertEqual(candidates, [1, 2])
        disconnect(2)
        XCTAssertEqual(candidates, [1])
        peer = 1
        write(1, "data", 1, 10)
        write(2, "data", 0, 90)
        write(2, "state", 2)
        disconnect(2)
        write(1, "data", 0, 11)
        XCTAssertEqual(messages, [Data([10, 11])])
        XCTAssertEqual(ends, 0)
        write(1, "state", 2)
        XCTAssertEqual(ends, 1)
        disconnect(1)
        XCTAssertEqual(ends, 2)
    }
}
