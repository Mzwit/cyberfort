// CYBERFORT Android.
//  :core  - pure Kotlin/JVM security logic shared by the app (fully unit-tested on any JVM).
//  :app   - the Android application. Included only when an Android SDK is available
//           (ANDROID_HOME / ANDROID_SDK_ROOT or sdk.dir in local.properties), so `:core` can be
//           built and tested on machines without the SDK.
pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("androidx.*")
                includeGroupByRegex("com\\.google\\.android.*")
                includeGroup("com.google.testing.platform")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
    plugins {
        id("com.android.application") version "9.5.3"
        id("org.jetbrains.kotlin.jvm") version "2.5.0"
        id("org.jetbrains.kotlin.plugin.serialization") version "2.5.0"
        id("org.jetbrains.kotlin.plugin.compose") version "2.5.0"
        id("com.google.devtools.ksp") version "2.3.15"
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("androidx.*")
                includeGroupByRegex("com\\.google\\.android.*")
                includeGroup("com.google.testing.platform")
            }
        }
        mavenCentral()
    }
}

rootProject.name = "cyberfort-android"
include(":core")

val localProps = java.util.Properties().apply {
    val f = file("local.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}
val sdkDir = localProps.getProperty("sdk.dir")
    ?: System.getenv("ANDROID_HOME")
    ?: System.getenv("ANDROID_SDK_ROOT")
if (sdkDir != null && file(sdkDir).isDirectory) {
    include(":app")
} else {
    logger.lifecycle("CYBERFORT: no Android SDK found; building :core only (the :app module is skipped).")
}
