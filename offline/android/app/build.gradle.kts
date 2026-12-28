plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("com.google.devtools.ksp")
    id("androidx.room3")
}

val rustRoot = rootDir.resolve("../rust").canonicalFile
val abis = listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
val nativeOutput = layout.buildDirectory.dir("generated/wholan/jniLibs")
val bindingsOutput = layout.buildDirectory.dir("generated/wholan/kotlin")
val ndkRevision = "29.0.14206865"
val sdkRoot = androidComponents.sdkComponents.sdkDirectory

android {
    namespace = "app.wholan.android"
    compileSdk { version = release(37) { minorApiLevel = 1 } }
    ndkVersion = ndkRevision
    defaultConfig {
        applicationId = "app.wholan.android"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    buildFeatures { compose = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }
    splits {
        abi {
            isEnable = true
            reset()
            include(*abis.toTypedArray())
            isUniversalApk = false
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    sourceSets["main"].jniLibs.directories.add(nativeOutput.get().asFile.path)
    sourceSets["main"].kotlin.directories.add(bindingsOutput.get().asFile.path)
}

kotlin { jvmToolchain(21) }
room3 { schemaDirectory("$projectDir/schemas") }

val buildCore = tasks.register<Exec>("buildCore") {
    workingDir(rustRoot)
    inputs.files(fileTree(rustRoot) { exclude("target/**") })
    inputs.property("ndkRevision", ndkRevision)
    inputs.property("abis", abis)
    outputs.dir(nativeOutput)
    environment("ANDROID_NDK_HOME", sdkRoot.get().dir("ndk/$ndkRevision").asFile)
    commandLine(listOf("cargo", "ndk", "--platform", "26", "-o", nativeOutput.get().asFile.path) +
        abis.flatMap { listOf("-t", it) } + listOf("build", "--locked", "--release", "-p", "wholan-core"))
}

val hostLibrary = rustRoot.resolve("target/debug/" + System.mapLibraryName("wholan_core"))
val buildHostLibrary = tasks.register<Exec>("buildHostLibrary") {
    workingDir(rustRoot)
    inputs.files(fileTree(rustRoot) { exclude("target/**") })
    outputs.file(hostLibrary)
    commandLine("cargo", "build", "--locked", "-p", "wholan-core")
}

val generateBindings = tasks.register<Exec>("generateBindings") {
    dependsOn(buildHostLibrary)
    workingDir(rustRoot)
    inputs.file(hostLibrary)
    inputs.files(fileTree(rustRoot) { exclude("target/**") })
    outputs.dir(bindingsOutput)
    commandLine("cargo", "run", "--locked", "-p", "wholan-bindgen", "--", "generate",
        "--language", "kotlin", "--no-format", "--out-dir", bindingsOutput.get().asFile,
        hostLibrary)
}

tasks.named("preBuild") { dependsOn(buildCore, generateBindings) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.ui:ui:1.13.1")
    implementation("androidx.compose.material3:material3:1.5.0")
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.10.0")
    implementation("androidx.room3:room3-runtime:3.0.3")
    ksp("androidx.room3:room3-compiler:3.0.3")
    implementation("net.java.dev.jna:jna:5.19.1@aar")
}
