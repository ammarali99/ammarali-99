// The Android shell around the Rust engines. It uses nothing but Android itself, so there are no dependencies.
// The engines are built first, with cargo-ndk, into src/main/jniLibs: see .github/workflows/android.yml.
plugins {
    id("com.android.application")
}

android {
    namespace = "io.github.ammarali99.networkapp"
    compileSdk = 37
    ndkVersion = "29.0.14206865"
    // There is no Kotlin code, so no Kotlin library either.
    enableKotlin = false

    defaultConfig {
        applicationId = "io.github.ammarali99.networkapp"
        minSdk = 29
        targetSdk = 36
        // Raise both for every version that is given to people. Android refuses to install a lower code over a higher one.
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildTypes {
        release {
            // The Java part is tiny, and Rust finds its methods by name: nothing to gain from shrinking it.
            isMinifyEnabled = false
            // It comes out unsigned. The key is used only in .github/workflows/android-release.yml.
        }
    }

    packaging {
        // Compressed in the APK: a smaller file to send around.
        jniLibs.useLegacyPackaging = true
        // Google's library for the model stays as it was published, so that check_apk.sh can compare it.
        jniLibs.keepDebugSymbols += "**/liblitert-lm.so"
    }

    lint {
        // Mistakes that crash the app on some phones only.
        fatal += listOf("NewApi", "InlinedApi", "MissingPermission", "MissingTranslation")
        abortOnError = true
        textReport = true
    }
}
