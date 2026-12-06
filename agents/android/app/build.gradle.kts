// NOTE: this module is built by CI (.github/workflows/android-ci.yml) on a runner with the Android SDK.
// It has not been compiled in the development container (no access to dl.google.com).
plugins {
    id("com.android.application")            // AGP 9 provides built-in Kotlin support
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("com.google.devtools.ksp")
}

android {
    namespace = "io.cyberfort.android"
    // Compose BOM 2026.11.01 libraries require compileSdk 37.1 or later.
    compileSdk {
        version = release(37) { minorApiLevel = 1 }
    }

    defaultConfig {
        applicationId = "io.cyberfort.android"
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "0.4.0"
        // Content-signing public keys, "keyId:hex[,keyId:hex]". Supplied by the release pipeline;
        // empty means the app refuses every content package (no detections are faked without them).
        buildConfigField("String", "CONTENT_KEYS", "\"${providers.gradleProperty("cyberfort.contentKeys").getOrElse("")}\"")
        buildConfigField("String", "DEFAULT_BACKEND", "\"${providers.gradleProperty("cyberfort.backendUrl").getOrElse("")}\"")
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    // Release signing comes only from the environment (CI secrets); the keystore is never committed.
    // Without it the release build is produced unsigned and must not be distributed.
    val keystorePath = System.getenv("CYBERFORT_KEYSTORE_FILE").orEmpty()
    if (keystorePath.isNotEmpty()) {
        signingConfigs {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = System.getenv("CYBERFORT_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("CYBERFORT_KEY_ALIAS")
                keyPassword = System.getenv("CYBERFORT_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (keystorePath.isNotEmpty()) signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
        textReport = true
        textOutput = file("stdout")
    }

    packaging { resources.excludes += setOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF") }
}

dependencies {
    implementation(project(":core"))
    implementation(platform("androidx.compose:compose-bom:2026.11.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
    implementation("androidx.work:work-runtime:2.12.0")
    implementation("androidx.room:room-runtime:2.8.5")
    implementation("androidx.room:room-ktx:2.8.5")
    ksp("androidx.room:room-compiler:2.8.5")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    debugImplementation("androidx.compose.ui:ui-tooling")
    implementation("androidx.compose.ui:ui-tooling-preview")
}
