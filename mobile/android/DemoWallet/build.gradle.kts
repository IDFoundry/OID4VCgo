// The demo wallet app: OID4VCWallet's counterpart of mobile/ios/DemoWallet.
// It links the release Go library unless -Poid4vc.testFramework=true.
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

android {
    namespace = "dev.idfoundry.oid4vcgo.demowallet"
    compileSdk = 37
    defaultConfig {
        applicationId = "dev.idfoundry.oid4vcgo.demowallet"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "0.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    buildFeatures {
        compose = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildTypes {
        create("shareable") {
            isDebuggable = false
            matchingFallbacks += "release"
            // build-shareable.sh signs this APK with the demo's own key.
        }
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
        }
    }
}

kotlin {
    jvmToolchain(17)
}

// -Pdemo.config=<file> bundles that configuration (the JSON
// build-shareable.sh writes) into the APK as assets/demo-config.json,
// which the app applies at its first launch (DemoConfiguration.load):
// an APK to hand a tester, configured without adb.
abstract class BundleDemoConfig : DefaultTask() {
    @get:InputFile
    abstract val config: RegularFileProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun copy() {
        config.get().asFile.copyTo(outputDir.get().file("demo-config.json").asFile, overwrite = true)
    }
}

val demoConfig = providers.gradleProperty("demo.config")
androidComponents {
    onVariants { variant ->
        if (demoConfig.isPresent) {
            val bundle = tasks.register<BundleDemoConfig>("bundleDemoConfig${variant.name.replaceFirstChar { it.uppercase() }}") {
                group = "build"
                description = "Bundles the -Pdemo.config file into the ${variant.name} APK's assets"
                config.set(file(demoConfig.get()))
            }
            variant.sources.assets?.addGeneratedSourceDirectory(bundle, BundleDemoConfig::outputDir)
        }
    }
}

// Guava, which the app's dependencies and lint bring in, raised past
// versions with published vulnerabilities (OSV, via the OpenSSF
// Scorecard) on every classpath; remove it once they require 33.7.2 or
// later themselves.
configurations.configureEach {
    resolutionStrategy.eachDependency {
        if (requested.group == "com.google.guava" && requested.name == "guava") {
            useVersion("33.7.2-android")
            because("GHSA-xxph-c9ww-hj94")
        }
    }
}

dependencies {
    implementation(project(":OID4VCWallet"))
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.browser)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.mlkit.barcode.scanning)
    implementation(libs.zxing.core)
    // The Digital Credentials API: Credential Manager's registry, and
    // its matchers for OpenID4VP's mdoc and SD-JWT VC entries.
    implementation(libs.androidx.credentials)
    implementation(libs.androidx.credentials.registry.provider)
    implementation(libs.androidx.credentials.registry.play.services)
    implementation(libs.androidx.credentials.registry.openid)
    implementation(libs.androidx.credentials.registry.mdoc)
    implementation(libs.androidx.credentials.registry.sdjwtvc)
    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
    // Keep Espresso aligned with the runner on current Android input APIs.
    androidTestImplementation(libs.androidx.test.espresso)
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
