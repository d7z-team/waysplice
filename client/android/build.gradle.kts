import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

plugins {
    id("com.android.application") version "9.0.1"
}

val fyneDir = providers.exec {
    workingDir("..")
    commandLine("go", "list", "-m", "-f", "{{.Dir}}", "fyne.io/fyne/v2")
}.standardOutput.asText.get().trim()

android {
    namespace = "net.d7z.waysplice"
    compileSdk = 36
    androidResources { generateLocaleConfig = true }
    bundle { language { enableSplit = false } }
    buildFeatures { resValues = true }
    defaultConfig {
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"

        // Share the SVG contours with the adaptive and status bar vector drawables.
        val logo = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file("../../logos/waysplice.svg"))
        val paths = logo.getElementsByTagName("path")
        for (i in 0 until paths.length) {
            val path = paths.item(i) as Element
            if (!path.hasAttribute("id")) continue
            val name = "logo_" + path.getAttribute("id")
            resValue("string", name, path.getAttribute("d"))
            resValue("color", name, path.getAttribute("fill"))
        }
    }
    sourceSets.getByName("main") {
        java.directories.add("$fyneDir/internal/driver/mobile/app")
        jniLibs.directories.add("build/jniLibs")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    splits.abi {
        isEnable = true
        reset()
        include("arm64-v8a", "x86_64")
        isUniversalApk = false
    }
    packaging.jniLibs {
        useLegacyPackaging = true
        keepDebugSymbols += "**/libwaysplice.so"
    }
}
