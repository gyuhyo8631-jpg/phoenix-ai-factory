plugins {
    id("com.android.application")
}

android {
    namespace = "com.koryeoginseng.sanyangsam"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.koryeoginseng.sanyangsam"
        minSdk = 24
        targetSdk = 34
        versionCode = 1
        versionName = "1.0.0"
    }

    signingConfigs {
        create("release") {
            storeFile = rootProject.file(System.getenv("KEYSTORE_PATH") ?: "keystore/release.p12")
            storeType = "PKCS12"
            storePassword = System.getenv("KEYSTORE_PASSWORD") ?: "sanyangsam2026"
            keyAlias = System.getenv("KEY_ALIAS") ?: "sanyangsam"
            keyPassword = System.getenv("KEY_PASSWORD") ?: "sanyangsam2026"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            signingConfig = signingConfigs.getByName("release")
        }
        debug {
            signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = false
    }
}
