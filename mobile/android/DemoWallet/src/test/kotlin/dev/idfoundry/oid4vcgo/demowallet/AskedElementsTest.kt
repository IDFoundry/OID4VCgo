package dev.idfoundry.oid4vcgo.demowallet

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Test

/** The reader shows an age question another age element answered as answered, not as withheld. */
class AskedElementsTest {
    private val mdl = "org.iso.18013.5.1"
    private val name = "family_name" to JsonPrimitive("Doe")

    private fun check(
        asked: List<String>, shared: Map<String, JsonElement>, ageAnswers: Map<String, String>,
        ages: List<AskedElements.AgeAnswer>, notShared: List<String>, namespace: String = mdl,
    ) = assertEquals(AskedElements(ages, notShared), AskedElements.of(asked, namespace, JsonObject(shared), ageAnswers))

    @Test
    fun anotherThresholdAnswers() {
        check(
            listOf("family_name", "portrait", "age_over_18"), mapOf(name, "age_over_21" to JsonPrimitive(true)),
            mapOf("age_over_18" to "age_over_21"),
            listOf(AskedElements.AgeAnswer("age_over_18", "age_over_21", true)), listOf("portrait"),
        )
        check(
            listOf("age_over_18"), mapOf("age_over_16" to JsonPrimitive(false)), mapOf("age_over_18" to "age_over_16"),
            listOf(AskedElements.AgeAnswer("age_over_18", "age_over_16", false)), emptyList(),
        )
    }

    @Test
    fun theElementAskedForIsShownByItself() =
        check(listOf("age_over_18"), mapOf("age_over_18" to JsonPrimitive(true)), mapOf("age_over_18" to "age_over_18"), emptyList(), emptyList())

    @Test
    fun anUnansweredQuestionIsNotShared() {
        check(listOf("age_over_18"), mapOf(name), emptyMap(), emptyList(), listOf("age_over_18"))
        check(
            listOf("age_over_18"), mapOf("age_over_21" to JsonPrimitive(true)), mapOf("age_over_18" to "age_over_21"),
            emptyList(), listOf("age_over_18"), namespace = "org.example.1",
        )
    }
}
