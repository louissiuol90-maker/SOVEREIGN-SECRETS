plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
android { namespace="com.arlo.veil"; compileSdk=35
 defaultConfig { applicationId="com.arlo.veil"; minSdk=26; targetSdk=35; versionCode=2; versionName="0.2" }
 buildTypes { release { isMinifyEnabled=false } }
 compileOptions { sourceCompatibility=JavaVersion.VERSION_17; targetCompatibility=JavaVersion.VERSION_17 }
 kotlinOptions { jvmTarget="17" } }
dependencies { /* framework only, no AndroidX/third-party */ }
