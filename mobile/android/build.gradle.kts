// Every configuration's versions are locked (gradle.lockfile, the
// buildscript's in buildscript-gradle.lockfile). After changing a
// dependency: ./gradlew resolveAndLockAll --write-locks
buildscript {
    configurations.classpath {
        resolutionStrategy.activateDependencyLocking()
    }
    // The build tools' own dependencies, raised past versions with
    // published vulnerabilities: gradle/build-tool-versions.txt.
    dependencies {
        constraints {
            rootDir.resolve("gradle/build-tool-versions.txt").readLines()
                .filter { it.isNotBlank() && !it.startsWith("#") }
                .forEach { classpath(it) }
        }
    }
}

plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.test) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.dokka) apply false
}

// The same for the tools that run in classpaths of their own, which the
// buildscript's constraints don't reach: the Android plugin's lint and
// Dokka's generator.
val toolVersions = rootDir.resolve("gradle/build-tool-versions.txt").readLines()
    .filter { it.isNotBlank() && !it.startsWith("#") }
    .associate { it.substringBeforeLast(":") to it.substringAfterLast(":") }

allprojects {
    dependencyLocking {
        lockAllConfigurations()
    }

    configurations.matching { it.name == "androidLintTool" || it.name.startsWith("dokka") }.configureEach {
        resolutionStrategy.eachDependency {
            toolVersions["${requested.group}:${requested.name}"]?.let {
                useVersion(it)
                because("a release without published vulnerabilities")
            }
        }
    }

    tasks.register("resolveAndLockAll") {
        group = "dependency locking"
        description = "Resolves every configuration, for --write-locks."
        notCompatibleWithConfigurationCache("resolves configurations at execution")
        doFirst {
            require(gradle.startParameter.isWriteDependencyLocks) { "run with --write-locks" }
        }
        doLast {
            // The classpaths: what builds and ships. Android's other
            // resolvable configurations need attributes to resolve.
            configurations.filter { it.isCanBeResolved && it.name.endsWith("Classpath") }.forEach { it.incoming.resolutionResult.root }
        }
    }
}
