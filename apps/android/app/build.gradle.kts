plugins {
    id("com.android.application") version "8.9.2"
    id("org.jetbrains.kotlin.android") version "2.1.20"
    id("org.jetbrains.kotlin.plugin.compose") version "2.1.20"
}
android {
    namespace = "org.cybershield.lab"
    compileSdk = 35
    defaultConfig {
        applicationId = "org.cybershield.lab"
        minSdk = 29
        targetSdk = 35
        versionCode = 8
        versionName = "0.8"
    }
    flavorDimensions += "tier"
    productFlavors {
        create("standard") {
            dimension = "tier"
            versionNameSuffix = "-standard"
        }
        create("advanced") {
            dimension = "tier"
            versionNameSuffix = "-advanced"
        }
    }
    signingConfigs {
        val ksPath = System.getenv("CS_KEYSTORE_PATH")
        if (!ksPath.isNullOrBlank()) {
            create("release") {
                storeFile = file(ksPath)
                storePassword = System.getenv("CS_KEYSTORE_PASS")
                keyAlias = System.getenv("CS_KEY_ALIAS")
                keyPassword = System.getenv("CS_KEY_PASS")
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            isDebuggable = false
            val rel = signingConfigs.findByName("release")
            if (rel != null) signingConfig = rel
        }
    }
    buildFeatures { compose = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
kotlin { jvmToolchain(17) }
dependencies {
    implementation("com.alphacephei:vosk-android:0.3.47@aar")
    implementation("net.java.dev.jna:jna:5.13.0@aar")
    implementation("com.google.zxing:core:3.5.3")
    implementation("com.google.mlkit:text-recognition:16.0.1")
    testImplementation("junit:junit:4.13.2")
    implementation(platform("androidx.compose:compose-bom:2025.04.01"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.foundation:foundation")
}
