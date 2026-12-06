plugins {
    kotlin("jvm") version "2.1.0"
    `java-library`
    `maven-publish`
}

group = "io.wsp"
version = "1.0.0"

repositories {
    mavenCentral()
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(22))
    }
}

kotlin {
    jvmToolchain(22)
}

// Compile the shared Java 22+ Panama FFM bindings alongside the Kotlin wrapper so
// sdk/kotlin builds standalone directly from the monorepo.
// For Android targets (API 24+), package `libwsp.so` under `jniLibs/{arm64-v8a,armeabi-v7a,x86_64}`
// and bind the same 32 C-ABI v1.3 exports (`0x00010003`, `caps = 0x3F`) via JNI or JNA.
sourceSets {
    main {
        java.srcDir("../java/src/main/java")
    }
}

tasks.withType<Test>().configureEach {
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

publishing {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
            artifactId = "wsp-kotlin"
        }
    }
}
