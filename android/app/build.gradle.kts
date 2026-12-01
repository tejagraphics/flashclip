plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "local.flashclip"
    compileSdk = 35
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "local.flashclip"
        minSdk = 26
        targetSdk = 35
        versionCode = 4
        versionName = "1.3.0"
    }

    val signingPath = providers.environmentVariable("FLASHCLIP_ANDROID_KEYSTORE")
    val signingPassword = providers.environmentVariable("FLASHCLIP_ANDROID_KEYSTORE_PASSWORD")
    if (signingPath.isPresent && signingPassword.isPresent) {
        signingConfigs.create("distribution") {
            storeFile = file(signingPath.get())
            storePassword = signingPassword.get()
            keyAlias = "flashclip"
            keyPassword = signingPassword.get()
        }
        buildTypes.getByName("release").signingConfig = signingConfigs.getByName("distribution")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}

