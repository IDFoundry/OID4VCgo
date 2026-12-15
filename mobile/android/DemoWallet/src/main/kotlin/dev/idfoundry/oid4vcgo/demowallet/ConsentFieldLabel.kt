package dev.idfoundry.oid4vcgo.demowallet

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable

/** App-authored names for mdoc elements the demo recognizes. */
private fun consentTitle(namespace: String, identifier: String): String? {
    if (namespace != "org.iso.18013.5.1" && namespace != "org.iso.23220.1" && namespace != "eu.europa.ec.eudi.pid.1") return null
    return when (identifier) {
        "family_name" -> "Family name"
        "given_name" -> "Given name"
        "birth_date" -> "Date of birth"
        "portrait" -> "Portrait"
        "issuing_country" -> "Issuing country"
        else -> identifier.takeIf { it.startsWith("age_over_") }?.removePrefix("age_over_")
            ?.takeIf { it.length == 2 && it.all { digit -> digit in '0'..'9' } }?.let { "Age over $it" }
    }
}

private fun visibleFieldName(value: String): String = buildString {
    value.codePoints().forEach { point ->
        when (Character.getType(point)) {
            Character.CONTROL.toInt(), Character.FORMAT.toInt(), Character.LINE_SEPARATOR.toInt(), Character.PARAGRAPH_SEPARATOR.toInt() ->
                append("\\u{").append(point.toString(16)).append('}')
            else -> appendCodePoint(point)
        }
    }
}

@Composable
internal fun ConsentFieldLabel(namespace: String, identifier: String) {
    val title = consentTitle(namespace, identifier)
    if (title != null) {
        Text(title)
    } else {
        Column {
            Text("Unrecognized field")
            Text("Namespace: " + visibleFieldName(namespace), style = MaterialTheme.typography.bodySmall)
            Text("Identifier: " + visibleFieldName(identifier), style = MaterialTheme.typography.bodySmall)
        }
    }
}
