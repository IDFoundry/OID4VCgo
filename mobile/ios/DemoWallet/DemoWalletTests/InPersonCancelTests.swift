import OID4VCWallet
import XCTest
@testable import DemoWallet

final class InPersonCancelTests: XCTestCase {
    /// The holder's Cancel is offered for as long as the session isn't over.
    @MainActor
    func testCancelIsOfferedUntilTheSessionIsOver() {
        let underWay: [ProximityPresentation.State?] = [nil, .waitingForReader, .connected, .responding]
        for state in underWay {
            XCTAssertTrue(InPersonModel.canCancel(state), "\(String(describing: state))")
        }
        struct Failure: Error {}
        let over: [ProximityPresentation.State] = [.presented(linkable: false), .declined, .readerEnded, .cancelled, .failed(Failure())]
        for state in over {
            XCTAssertFalse(InPersonModel.canCancel(state), "\(state)")
        }
    }
}
