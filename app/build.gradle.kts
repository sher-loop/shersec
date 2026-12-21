plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.infrascan"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.infrascan"
        minSdk = 24
        targetSdk = 35
        versionCode = 10
        versionName = "1.7.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Signed with the debug key so the APK installs directly. Swap for a real keystore before publishing.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true; buildConfig = true }
    packaging { resources.excludes += "/META-INF/{AL2.0,LGPL2.1}" }
}

dependencies {
    val bom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(bom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("androidx.work:work-runtime-ktx:2.9.1")
    // SSH client for credentialed checks (maintained fork of JSch, BSD licence).
    implementation("com.github.mwiede:jsch:2.28.9")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    // Android's org.json is a stub on the JVM; unit tests need the real one.
    testImplementation("org.json:json:20240303")
}

// Lets the live-target unit test be pointed at a real host: -PscanTarget=<ip> [-PexpectOpen=22,80]
tasks.withType<Test>().configureEach {
    listOf("scanTarget", "expectOpen", "webPreview", "webPreviewTheme").forEach { k -> project.findProperty(k)?.let { systemProperty(k, it) } }
    testLogging { showStandardStreams = true }
}
