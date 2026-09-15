import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val ndkVersionName = "27.3.13750724"
val rustAbis = listOf("arm64-v8a", "x86_64")
val repoRoot: File = rootDir.parentFile.parentFile
val jniLibsDir = file("src/main/jniLibs")
val uniffiOutDir = layout.buildDirectory.dir("generated/uniffi").get().asFile

// Release signing key lives outside the repository (keystore.properties is
// git-ignored). Without it, release builds stay unsigned rather than silently
// falling back to the debug key.
val keystoreProperties = Properties().apply {
    val file = rootProject.file("keystore.properties")
    if (file.exists()) file.inputStream().use { load(it) }
}

android {
    namespace = "com.passaway.android"
    compileSdk = 35
    ndkVersion = ndkVersionName

    defaultConfig {
        applicationId = "com.passaway.android"
        minSdk = 28
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += rustAbis }
    }

    signingConfigs {
        if (!keystoreProperties.isEmpty) {
            create("release") {
                storeFile = file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            // Not debuggable (no run-as / debugger attach on a USB-debuggable
            // phone), FLAG_SECURE on, signed with the private release key.
            isDebuggable = false
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures {
        compose = true
        buildConfig = true
    }

    sourceSets["main"].java.srcDir(uniffiOutDir)
}

// Rust core → libpassaway_ffi.so for each ABI (cargo-ndk), then Kotlin
// bindings generated from the compiled library (UniFFI).
val cargoNdk by tasks.registering(Exec::class) {
    group = "rust"
    workingDir = repoRoot
    environment("ANDROID_NDK_HOME", android.sdkDirectory.resolve("ndk/$ndkVersionName").absolutePath)
    val targets = rustAbis.flatMap { listOf("-t", it) }
    commandLine(listOf("cargo", "ndk", "--platform", "28") + targets + listOf("-o", jniLibsDir.absolutePath, "build", "-p", "passaway-ffi", "--release"))
    inputs.dir(repoRoot.resolve("core/src"))
    inputs.dir(repoRoot.resolve("core-ffi/src"))
    inputs.file(repoRoot.resolve("Cargo.lock"))
    outputs.dir(jniLibsDir)
}

// The release .so files are stripped (workspace profile), which removes the
// UniFFI metadata; bindings are generated from an unstripped host build of
// the same crate instead (the metadata is target-independent).
val hostFfiLibrary: File = repoRoot.resolve(
    "target/debug/" + when {
        System.getProperty("os.name").lowercase().contains("windows") -> "passaway_ffi.dll"
        System.getProperty("os.name").lowercase().contains("mac") -> "libpassaway_ffi.dylib"
        else -> "libpassaway_ffi.so"
    },
)

val hostFfiBuild by tasks.registering(Exec::class) {
    group = "rust"
    workingDir = repoRoot
    commandLine("cargo", "build", "-p", "passaway-ffi", "--lib")
    inputs.dir(repoRoot.resolve("core/src"))
    inputs.dir(repoRoot.resolve("core-ffi/src"))
    outputs.file(hostFfiLibrary)
}

val uniffiBindings by tasks.registering(Exec::class) {
    group = "rust"
    dependsOn(cargoNdk, hostFfiBuild)
    workingDir = repoRoot
    commandLine(
        "cargo", "run", "-q", "-p", "passaway-ffi", "--bin", "uniffi-bindgen", "generate",
        "--library", hostFfiLibrary.absolutePath,
        "--language", "kotlin", "--no-format", "--out-dir", uniffiOutDir.absolutePath,
    )
    inputs.file(hostFfiLibrary)
    outputs.dir(uniffiOutDir)
}

tasks.named("preBuild") { dependsOn(uniffiBindings) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.10.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.lifecycle:lifecycle-process:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.credentials:credentials:1.5.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.5.0")
    implementation("com.google.android.libraries.identity.googleid:googleid:1.1.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("net.java.dev.jna:jna:5.17.0@aar")
}
