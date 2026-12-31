import groovy.json.JsonOutput
import java.time.Instant
import org.gradle.api.artifacts.component.ProjectComponentIdentifier
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

fun configValue(name: String): String =
    (providers.gradleProperty(name).orNull
        ?: System.getenv(name)
        ?: "")
        .trim()

fun buildConfigString(value: String): String =
    "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

// Production signing material is injected only by the release environment.
// A partially configured release must fail rather than silently produce an
// unsigned artifact that could be mistaken for a store build.
val releaseSigningValues = listOf(
    System.getenv("TESSERA_RELEASE_STORE_FILE"),
    System.getenv("TESSERA_RELEASE_STORE_PASSWORD"),
    System.getenv("TESSERA_RELEASE_KEY_ALIAS"),
    System.getenv("TESSERA_RELEASE_KEY_PASSWORD"),
).map { it?.trim()?.takeIf(String::isNotEmpty) }
val releaseSigningEnabled = releaseSigningValues.all { it != null }
val releaseSigningPartial = releaseSigningValues.any { it != null } && !releaseSigningEnabled
if (releaseSigningPartial) {
    throw GradleException(
        "Set all TESSERA_RELEASE_STORE_FILE, TESSERA_RELEASE_STORE_PASSWORD, " +
            "TESSERA_RELEASE_KEY_ALIAS and TESSERA_RELEASE_KEY_PASSWORD, or none.",
    )
}

android {
    namespace = "com.tessera.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.tessera.app"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("String", "AUTH_BASE_URL", buildConfigString(configValue("AUTH_BASE_URL")))
        buildConfigField("String", "SUPPORT_EMAIL", buildConfigString(configValue("SUPPORT_EMAIL")))
        buildConfigField("String", "AUTH_TLS_PINS", buildConfigString(configValue("AUTH_TLS_PINS")))
        buildConfigField("String", "FCM_PROJECT_ID", buildConfigString(configValue("FCM_PROJECT_ID")))
        buildConfigField("String", "FCM_APPLICATION_ID", buildConfigString(configValue("FCM_APPLICATION_ID")))
        buildConfigField("String", "FCM_API_KEY", buildConfigString(configValue("FCM_API_KEY")))
        buildConfigField("String", "FCM_SENDER_ID", buildConfigString(configValue("FCM_SENDER_ID")))
    buildConfigField(
        "String",
        "PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER",
        buildConfigString(configValue("PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER")),
    )
    }

    signingConfigs {
        if (releaseSigningEnabled) {
            create("release") {
                storeFile = file(releaseSigningValues[0]!!)
                storePassword = releaseSigningValues[1]
                keyAlias = releaseSigningValues[2]
                keyPassword = releaseSigningValues[3]
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig = signingConfigs.findByName("release")
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
        isCoreLibraryDesugaringEnabled = true
    }

    bundle {
        abi {
            enableSplit = true
        }
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = false
            isReturnDefaultValues = false
        }
    }

    packaging {
        resources {
            excludes += setOf(
                "META-INF/DEPENDENCIES",
                "META-INF/LICENSE",
                "META-INF/LICENSE.txt",
                "META-INF/NOTICE",
                "META-INF/NOTICE.txt",
            )
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_21)
    }
}

dependencies {
    implementation(project(":core"))
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-process:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.navigation:navigation-compose:2.8.5")
    implementation("androidx.work:work-runtime-ktx:2.10.0")

    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    debugImplementation("androidx.compose.ui:ui-tooling")
    // AndroidJUnitRunner/Compose test host resolves javax.inject from the app
    // classloader on this AGP/test-runner combination; debug-only, never shipped.
    debugImplementation("javax.inject:javax.inject:1")

    implementation("androidx.credentials:credentials:1.5.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.5.0")
    implementation("com.google.zxing:core:3.5.3")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("com.google.firebase:firebase-messaging:24.1.1")
    implementation("com.google.android.play:integrity:1.4.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.10.2")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
    // Android's android.jar JSONObject is a stub in JVM tests.
    testImplementation("org.json:json:20250107")

    androidTestImplementation(platform("androidx.compose:compose-bom:2024.12.01"))
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")
    androidTestImplementation("javax.inject:javax.inject:1")
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

/**
 * CycloneDX 1.5 SBOM for the Android release runtime graph. This intentionally
 * uses Gradle's resolved artifact graph instead of a plugin from the Gradle
 * Plugin Portal, which is not reachable from the restricted build network.
 */
tasks.register("androidSbom") {
    group = "reporting"
    description = "Generates CycloneDX JSON for releaseRuntimeClasspath"
    val outputFile = layout.buildDirectory.file("reports/android-sbom.cdx.json")
    outputs.file(outputFile)
    doLast {
        val configuration = configurations.getByName("releaseRuntimeClasspath")
        val versionName = android.defaultConfig.versionName ?: "0.0.0"
        val components = linkedMapOf<String, Map<String, Any>>()
        fun addComponent(group: String, name: String, version: String) {
            if (group.isBlank() || name.isBlank() || version.isBlank()) return
            val purl = "pkg:maven/$group/$name@$version"
            components[purl] = linkedMapOf(
                "type" to "library",
                "bom-ref" to purl,
                "group" to group,
                "name" to name,
                "version" to version,
                "purl" to purl,
            )
        }
        for (component in configuration.incoming.resolutionResult.allComponents) {
            val id = component.id
            if (id is ProjectComponentIdentifier) {
                val name = id.projectPath.substringAfterLast(':')
                // The app itself is the SBOM root component, not a dependency.
                if (name.isNotBlank() && name != "app") {
                    addComponent("com.tessera", name, versionName)
                }
            } else {
                val module = component.moduleVersion
                if (module != null) {
                    addComponent(module.group, module.name, module.version)
                }
            }
        }
        val rootRef = "pkg:generic/com.tessera.app@$versionName"
        val bom = linkedMapOf(
            "bomFormat" to "CycloneDX",
            "specVersion" to "1.5",
            "version" to 1,
            "metadata" to linkedMapOf(
                "timestamp" to Instant.now().toString(),
                "tools" to linkedMapOf(
                    "components" to listOf(
                        linkedMapOf(
                            "type" to "application",
                            "name" to "tessera-android-sbom",
                            "version" to "1",
                        ),
                    ),
                ),
                "component" to linkedMapOf(
                    "type" to "application",
                    "bom-ref" to rootRef,
                    "name" to "com.tessera.app",
                    "version" to versionName,
                ),
            ),
            "components" to components.values.toList(),
            "dependencies" to listOf(
                linkedMapOf(
                    "ref" to rootRef,
                    "dependsOn" to components.keys.toList(),
                ),
            ),
        )
        outputFile.get().asFile.parentFile.mkdirs()
        outputFile.get().asFile.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(bom)))
    }
}
