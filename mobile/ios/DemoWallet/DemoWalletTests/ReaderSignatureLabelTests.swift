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

extension ReaderSignatureLabelTests {
    /// The reader shows an age question another age element answered as
    /// answered, not as withheld, for an mDL and a Photo ID.
    func testReaderShowsAnAgeAnsweredByAnotherThreshold() {
        let mdl = "org.iso.18013.5.1.mDL", photoID = "org.iso.23220.photoid.1"
        for (doctype, namespace) in [(mdl, "org.iso.18013.5.1"), (photoID, "org.iso.23220.1")] {
            let over = AskedElements(["family_name", "portrait", "age_over_18"], of: doctype, in: namespace,
                                     shared: ["family_name": .string("Doe"), "age_over_21": .bool(true)], ageAnswers: ["age_over_18": "age_over_21"])
            XCTAssertEqual(over.ages, [.init(asked: "age_over_18", answeredBy: "age_over_21", value: true)])
            XCTAssertEqual(over.notShared, ["portrait"])

            let under = AskedElements(["age_over_18"], of: doctype, in: namespace, shared: ["age_over_16": .bool(false)], ageAnswers: ["age_over_18": "age_over_16"])
            XCTAssertEqual(under.ages, [.init(asked: "age_over_18", answeredBy: "age_over_16", value: false)])
            XCTAssertEqual(under.notShared, [])

            let itself = AskedElements(["age_over_18"], of: doctype, in: namespace, shared: ["age_over_18": .bool(true)], ageAnswers: ["age_over_18": "age_over_18"])
            XCTAssertTrue(itself.ages.isEmpty && itself.notShared.isEmpty)

            let withheld = AskedElements(["age_over_18"], of: doctype, in: namespace, shared: ["family_name": .string("Doe")], ageAnswers: [:])
            XCTAssertTrue(withheld.ages.isEmpty)
            XCTAssertEqual(withheld.notShared, ["age_over_18"])
        }
        for (doctype, namespace) in [(mdl, "org.iso.23220.1"), (photoID, "org.iso.18013.5.1"), ("org.example.card", "org.iso.18013.5.1")] {
            let elsewhere = AskedElements(["age_over_18"], of: doctype, in: namespace, shared: ["age_over_21": .bool(true)], ageAnswers: ["age_over_18": "age_over_21"])
            XCTAssertEqual(elsewhere.notShared, ["age_over_18"])
        }
    }
}
