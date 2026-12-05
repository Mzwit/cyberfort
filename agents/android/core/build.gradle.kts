plugins {
    id("org.jetbrains.kotlin.jvm")
    id("org.jetbrains.kotlin.plugin.serialization")
}

kotlin {
    // Android supports Java 17 bytecode; keep :core consumable by the app module.
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    // Ed25519 verification that behaves identically on desktop JVMs and every Android API level >= 29.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("com.squareup.okhttp3:okhttp:5.5.1")

    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:6.1.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("com.squareup.okhttp3:mockwebserver3:5.5.1")
    testImplementation("org.bouncycastle:bcpkix-jdk18on:1.87")
}

tasks.test {
    maxHeapSize = "1g"
    useJUnitPlatform()
    // Fixtures shared with the Rust engine and the Windows agent (same signing key, same packages).
    systemProperty("cyberfort.fixtures", rootProject.file("../windows/tests/Cyberfort.Agent.Tests/fixtures").absolutePath)
    environment("CYBERFORT_E2E_API", System.getenv("CYBERFORT_E2E_API") ?: "")
    environment("CYBERFORT_REAL_APK", System.getenv("CYBERFORT_REAL_APK") ?: "")
    environment("CYBERFORT_E2E_ENROLL_TOKEN", System.getenv("CYBERFORT_E2E_ENROLL_TOKEN") ?: "")
    testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
