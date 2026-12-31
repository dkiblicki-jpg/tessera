pluginManagement {
    repositories {
        // All root plugins (AGP, Kotlin, Compose compiler) are published to
        // Google Maven or Maven Central. Do not consult the Gradle Plugin Portal
        // here: it is not required and can make resolution hang behind a
        // restricted network.
        google()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    // Do not inherit host/init-script regional mirrors: they are not part of
    // the build contract and a slow mirror can hang dependency resolution.
    // Google Maven + Maven Central are the reviewed repositories below.
    repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "tessera-android"
include(":core")
include(":app")
