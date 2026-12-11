import SwiftUI
import XCTest
@testable import DemoWallet

final class ReaderSignatureLabelTests: XCTestCase {
    @MainActor
    func testConsentRendersTheReaderTrustDecision() throws {
        for (trusted, expected) in [(true, "A trusted reader signed the request details."),
                                    (false, "The request details have no trusted reader signature.")] {
            let label = ReaderSignatureLabel(signedByTrustedReader: trusted)
            let actual = try XCTUnwrap(ImageRenderer(content: label.fixedSize()).uiImage?.pngData())
            let reference = Text(expected).font(.footnote).fixedSize()
            XCTAssertEqual(actual, try XCTUnwrap(ImageRenderer(content: reference).uiImage?.pngData()))
        }
    }
}
