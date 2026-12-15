import SwiftUI
import OID4VCWallet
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

extension ReaderSignatureLabelTests {
    @MainActor
    func testConsentFieldNamesAreScopedToTheirNamespace() throws {
        let mdl = "org.iso.18013.5.1"
        XCTAssertEqual(ConsentFieldLabel(namespace: mdl, identifier: "family_name").title, "Family name")
        XCTAssertEqual(ConsentFieldLabel(namespace: mdl, identifier: "age_over_18").title, "Age over 18")
        for (ns, id) in [("private.example", "family_name"), (mdl, "Reader verified"), (mdl, "age_over_18 years")] {
            let label = ConsentFieldLabel(namespace: ns, identifier: id)
            XCTAssertNil(label.title)
            let expected = VStack(alignment: .leading) {
                Text("Unrecognized field")
                Text(verbatim: "Namespace: " + ns).font(.caption)
                Text(verbatim: "Identifier: " + id).font(.caption)
            }
            XCTAssertEqual(try XCTUnwrap(ImageRenderer(content: label.fixedSize()).uiImage?.pngData()),
                           try XCTUnwrap(ImageRenderer(content: expected.fixedSize()).uiImage?.pngData()))
        }
        XCTAssertEqual(ConsentFieldLabel.visible("one\ntwo"), "one\\u{a}two")
    }
}

extension ReaderSignatureLabelTests {
    func testConsentDisclosesOnlyTheSelectedPrivateField() {
        let omitted = MdocPresentation.Element(namespace: "private/a", identifier: "family_name", retain: false)
        let selected = MdocPresentation.Element(namespace: "private", identifier: "a/family_name", retain: true)
        XCTAssertEqual(ConsentFieldChoice.selected([omitted, selected], in: 0, excluding: [ConsentFieldChoice(0, omitted)]), [selected])
        XCTAssertEqual(ConsentFieldChoice.selected([omitted], in: 1, excluding: [ConsentFieldChoice(0, omitted)]), [omitted])
    }
}
