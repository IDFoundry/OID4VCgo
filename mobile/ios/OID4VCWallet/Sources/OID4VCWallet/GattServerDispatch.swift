import Foundation

/// Routes server callbacks on the peripheral queue after a peer is selected.
final class GattServerDispatch<ID: Equatable, C: Equatable> {
    private let state: C
    private let data: C
    private var reassembler = BleChunks.Reassembler()

    init(state: C, data: C) {
        self.state = state
        self.data = data
    }

    func write(peer: ID?, from: ID, characteristic: C, value: Data,
               candidate: () -> Void, message: (Data) -> Void, fail: (ProximityTransportError) -> Void) {
        guard let peer else { candidate(); return }
        guard peer == from else { return }
        if characteristic == state && value == GattCharacteristics.end {
            fail(ProximityTransportError("the other device ended the session", peerEnded: true))
        } else if characteristic == data {
            do {
                if let whole = try reassembler.add(value) { message(whole) }
            } catch {
                fail(ProximityTransportError("a malformed chunk: \\(error)"))
            }
        }
    }

    func disconnect(peer: ID?, from: ID, candidate: () -> Void, committed: () -> Void) {
        guard let peer else { candidate(); return }
        if peer == from { committed() }
    }
}
