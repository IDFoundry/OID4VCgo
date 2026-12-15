import Foundation
import OID4VCWallet
import SwiftUI

/// A holder-facing title for a requested mdoc data element. Private fields
/// keep their original namespace and identifier in the disclosure.
struct ConsentFieldLabel: View {
    let namespace: String
    let identifier: String

    var title: String? {
        switch namespace {
        case "org.iso.18013.5.1", "org.iso.23220.1", "eu.europa.ec.eudi.pid.1": break
        default: return nil
        }
        switch identifier {
        case "family_name": return "Family name"
        case "given_name": return "Given name"
        case "birth_date": return "Date of birth"
        case "portrait": return "Portrait"
        case "issuing_country": return "Issuing country"
        default:
            let prefix = "age_over_"
            guard identifier.hasPrefix(prefix) else { return nil }
            let age = identifier.dropFirst(prefix.count)
            guard age.utf8.count == 2, age.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
            return "Age over " + age
        }
    }

    var body: some View {
        if let title {
            Text(verbatim: title)
        } else {
            VStack(alignment: .leading) {
                Text("Unrecognized field")
                Text(verbatim: "Namespace: " + Self.visible(namespace)).font(.caption)
                Text(verbatim: "Identifier: " + Self.visible(identifier)).font(.caption)
            }
        }
    }

    /// Render invisible direction and line controls explicitly in technical names.
    static func visible(_ value: String) -> String {
        value.unicodeScalars.map { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: return "\\u{" + String(scalar.value, radix: 16) + "}"
            default: return String(scalar)
            }
        }.joined()
    }
}

/// Identifies a disclosure independently of the text displayed to the holder.
struct ConsentFieldChoice: Hashable {
    let document: Int
    let namespace: String
    let identifier: String

    init(_ document: Int, _ field: MdocPresentation.Element) {
        self.document = document
        namespace = field.namespace
        identifier = field.identifier
    }

    static func selected(_ fields: [MdocPresentation.Element], in document: Int,
                         excluding: Set<Self>) -> [MdocPresentation.Element] {
        fields.filter { !excluding.contains(Self(document, $0)) }
    }
}
