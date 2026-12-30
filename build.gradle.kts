import java.util.jar.JarInputStream

plugins {
    kotlin("jvm") version "2.3.20"
    kotlin("plugin.serialization") version "2.3.20"
}

group = "org.iotsplab.akiba.process"   // Change this to your own group

repositories {
    mavenCentral()
}

val PublicConfiguration by configurations.register("Public")

/**
 * Optional: package module Kotlin sources into the module jar under
 * `sources/<ModuleName>/...` so other modules (and the agent) can inspect the
 * public API without access to the source tree. Enable with
 * `-PakibaPackSources=true`.
 */
val packModuleSources = providers.gradleProperty("akibaPackSources")
    .map { it.equals("true", ignoreCase = true) }
    .orElse(false)

data class ModuleMetadata(
    val moduleName: String,         // All codes should be located in `src/$moduleName/`
    val mainClassPath: String,      // Full class path of main class
    val authors: List<String>,
    val version: String,
    val briefDescription: String
) {
    val doc: Map<String, String>   // Key: Documentation language, Value: Documentation
    val configuration by configurations.register(moduleName)

    init {
        val d = mutableMapOf<String, String>()
        for ((lang, docDir) in ModuleMetadata.docDir) {
            val docFile = projectDir.resolve("$docDir/$moduleName.md")
            if (docFile.exists())
                d[lang] = docFile.readText()
        }
        doc = d
    }

    companion object {
        val docDir = mapOf(
            "en" to "usages",
            "zh" to "usages_zh"
        )
    }
}

/***********************************************************************************************************************
 * MODULE DEFINITION START, DO NOT CHANGE CODES OUTSIDE THIS BLOCK
 ***********************************************************************************************************************/

// Append your module here
val localModules = listOf(         // Register module metadata here: authors, version, brief description
    ModuleMetadata(
        moduleName = "AddressSpaceAnalyzer",
        mainClassPath = "org.iotsplab.akiba.process.AddressSpaceAnalyzer",
        authors = listOf("Hornos3"),
        version = "1.2",
        briefDescription = "Firmware address space resolver"
    ),
    ModuleMetadata(
        moduleName = "ZeroTrimmer",
        mainClassPath = "org.iotsplab.akiba.process.ZeroTrimmer",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Drops long zero runs from a program's memory"
    ),
    ModuleMetadata(
        moduleName = "ReadOnlyProbe",
        mainClassPath = "org.iotsplab.akiba.process.ReadOnlyProbe",
        authors = listOf("Akiba"),
        version = "1.0",
        briefDescription = "Read-only test module: reports a program's shape without changing it"
    ),
    ModuleMetadata(
        moduleName = "AutoAnalyzer",
        mainClassPath = "org.iotsplab.akiba.process.AutoAnalyzer",
        authors = listOf("Akiba"),
        version = "1.1",
        briefDescription = "Run Ghidra auto analysis, skipping programs already marked analyzed unless configured otherwise"
    ),
    ModuleMetadata(
        moduleName = "ArchChecker",
        mainClassPath = "org.iotsplab.akiba.process.ArchChecker",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Check if the arch of a binary file is right"
    ),
    ModuleMetadata(
        moduleName = "AkibaArch",
        mainClassPath = "org.iotsplab.akiba.process.AkibaArch",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Identify arch and format from the file header"
    ),
    ModuleMetadata(
        moduleName = "ARMBaseFinder",
        mainClassPath = "org.iotsplab.akiba.process.ARMBaseFinder",
        authors = listOf("Hornos3"),
        version = "1.4",
        briefDescription = "Find the base address of firmware files"
    ),
    ModuleMetadata(
        moduleName = "ArmBaseLocator",
        mainClassPath = "org.iotsplab.akiba.process.ArmBaseLocator",
        authors = listOf("Akiba"),
        version = "3.1",
        briefDescription = "Read-only ARM Cortex-M load-base and reset-entry locator"
    ),
    ModuleMetadata(
        moduleName = "MCUFirmwareBaseLocator",
        mainClassPath = "org.iotsplab.akiba.process.MCUFirmwareBaseLocator",
        authors = listOf("Akiba"),
        version = "1.7",
        briefDescription = "Read-only base and entry locator for multi-architecture MCU firmware"
    ),
    ModuleMetadata(
        moduleName = "VendorMcuIdentifier",
        mainClassPath = "org.iotsplab.akiba.process.VendorMcuIdentifier",
        authors = listOf("Akiba"),
        version = "1.4",
        briefDescription = "Identify ISA, vendor and MCU model from raw firmware bytes"
    ),
    ModuleMetadata(
        moduleName = "ConvertFirmToELF",
        mainClassPath = "org.iotsplab.akiba.process.ConvertFirmToELF",
        authors = listOf("Hornos3"),
        version = "1.2",
        briefDescription = "Convert firmware bin files to ELF files"
    ),
    ModuleMetadata(           // DEPRECATED
        moduleName = "CortexEmulator",
        mainClassPath = "org.iotsplab.akiba.process.CortexEmulator",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Ghidra emulator for ARM Cortex-M binary files"
    ),
    ModuleMetadata(
        moduleName = "EnhancedFunctionFinder",
        mainClassPath = "org.iotsplab.akiba.process.EnhancedFunctionFinder",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Function finder using Ghidra's machine-learning methods"
    ),
    ModuleMetadata(
        moduleName = "Entropy",
        mainClassPath = "org.iotsplab.akiba.process.Entropy",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Get the entropy of a file"
    ),
    ModuleMetadata(
        moduleName = "EntryFinder",
        mainClassPath = "org.iotsplab.akiba.process.EntryFinder",
        authors = listOf("Hornos3"),
        version = "1.1",
        briefDescription = "Try to find the entry point of a firmware file"
    ),
    ModuleMetadata(
        moduleName = "ExternalDynamicChecker",
        mainClassPath = "org.iotsplab.akiba.process.ExternalDynamicChecker",
        authors = listOf("Hornos3"),
        version = "1.1",
        briefDescription = "Check the validity of entry points from external sources"
    ),
    ModuleMetadata(
        moduleName = "Firmline",
        mainClassPath = "org.iotsplab.akiba.process.Firmline",
        authors = listOf("Hornos3"),
        version = "1.1",
        briefDescription = "Firmline's runner, a static analysis tool of firmware files"
    ),
    ModuleMetadata(
        moduleName = "FirmlineBaseChecker",
        mainClassPath = "org.iotsplab.akiba.process.FirmlineBaseChecker",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Check if base addresses got from Firmline is right"
    ),
    ModuleMetadata(
        moduleName = "FirmlineOnFuzzware",
        mainClassPath = "org.iotsplab.akiba.process.FirmlineOnFuzzware",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Run fuzzing tools Fuzzware using Firmline's data"
    ),
    ModuleMetadata(
        moduleName = "FirmlineOnFuzzwareReplay",
        mainClassPath = "org.iotsplab.akiba.process.FirmlineOnFuzzwareReplay",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Run fuzzing tools Fuzzware to replay crash inputs from fuzz instances using Firmline's data"
    ),
    ModuleMetadata(
        moduleName = "FirmRCA",
        mainClassPath = "org.iotsplab.akiba.process.FirmRCA",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "FirmRCA's runner, a post-fuzzing analysis tool to locate core reasons of crashes"
    ),
    ModuleMetadata(
        moduleName = "FirmXRay",
        mainClassPath = "org.iotsplab.akiba.process.FirmXRay",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "FirmXRay's runner, a static analysis tool to get base addresses of firmware files"
    ),
    ModuleMetadata(
        moduleName = "FirmXRayOnFuzzware",
        mainClassPath = "org.iotsplab.akiba.process.FirmXRayOnFuzzware",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Run fuzzing tools Fuzzware using FirmXRay's data"
    ),
    ModuleMetadata(
        moduleName = "FuzzwareAdmissionTest",
        mainClassPath = "org.iotsplab.akiba.process.FuzzwareAdmissionTest",
        authors = listOf(),
        version = "1.0",
        briefDescription = ""
    ),
    ModuleMetadata(
        moduleName = "HoedurAdmissionTest",
        mainClassPath = "org.iotsplab.akiba.process.HoedurAdmissionTest",
        authors = listOf(),
        version = "1.0",
        briefDescription = ""
    ),
    ModuleMetadata(
        moduleName = "MultiFuzzAdmissionTest",
        mainClassPath = "org.iotsplab.akiba.process.MultiFuzzAdmissionTest",
        authors = listOf(),
        version = "1.0",
        briefDescription = ""
    ),
    ModuleMetadata(
        moduleName = "AidFuzzerAdmissionTest",
        mainClassPath = "org.iotsplab.akiba.process.AidFuzzerAdmissionTest",
        authors = listOf(),
        version = "1.0",
        briefDescription = ""
    ),
    ModuleMetadata(
        moduleName = "P2IMGateway",
        mainClassPath = "org.iotsplab.akiba.process.P2IMGateway",
        authors = listOf(),
        version = "1.0",
        briefDescription = ""
    ),
    ModuleMetadata(
        moduleName = "P2IMRunner",
        mainClassPath = "org.iotsplab.akiba.process.P2IMRunner",
        authors = listOf(),
        version = "1.0",
        briefDescription = ""
    ),
    ModuleMetadata(
        moduleName = "FirmXRayOnFuzzwareReplay",
        mainClassPath = "org.iotsplab.akiba.process.FirmXRayOnFuzzwareReplay",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Run fuzzing tools Fuzzware to replay crash inputs from fuzz instances using FirmXRay's data"
    ),
    ModuleMetadata(
        moduleName = "FunctionFinder",
        mainClassPath = "org.iotsplab.akiba.process.FunctionFinder",
        authors = listOf("Akiba"),
        version = "1.10",
        briefDescription = "Architecture-agnostic recovery of functions missed by Ghidra auto-analysis"
    ),
    ModuleMetadata(
        moduleName = "FuzzwareEmu",
        mainClassPath = "org.iotsplab.akiba.process.FuzzwareEmu",
        authors = listOf("Hornos3"),
        version = "1.1",
        briefDescription = "Run emulation from Fuzzware to emulate a firmware file"
    ),
    ModuleMetadata(
        moduleName = "FuzzwareGateway",
        mainClassPath = "org.iotsplab.akiba.process.FuzzwareGateway",
        authors = listOf("Hornos3"),
        version = "1.1",
        briefDescription = "Generate Fuzzware configs and do some other required works before fuzzing"
    ),
    ModuleMetadata(
        moduleName = "FuzzwarePipeline",
        mainClassPath = "org.iotsplab.akiba.process.FuzzwarePipeline",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Run Fuzzware fuzzing, a firmware fuzzing tool"
    ),
    ModuleMetadata(
        moduleName = "FuzzwareReplay",
        mainClassPath = "org.iotsplab.akiba.process.FuzzwareReplay",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Run Fuzzware replay to replay crash inputs from fuzz instances"
    ),
    ModuleMetadata(
        moduleName = "FuzzwareStat",
        mainClassPath = "org.iotsplab.akiba.process.FuzzwareStat",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Get status information of fuzzing instances of Fuzzware"
    ),
    ModuleMetadata(
        moduleName = "HasRTOS",
        mainClassPath = "org.iotsplab.akiba.process.HasRTOS",
        authors = listOf("Hornos3"),
        version = "1.1",
        briefDescription = "Confirm whether an ARM Cortex-M firmware file has an RTOS or not"
    ),
    ModuleMetadata(
        moduleName = "HoedurFuzz",
        mainClassPath = "org.iotsplab.akiba.process.HoedurFuzz",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Run Hoedur fuzzing, a firmware fuzzing tool"
    ),
    ModuleMetadata(
        moduleName = "HoedurStatistics",
        mainClassPath = "org.iotsplab.akiba.process.HoedurStatistics",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Get status information of fuzzing instances of Hoedur"
    ),
    ModuleMetadata(
        moduleName = "IoTGeneralStructures",
        mainClassPath = "org.iotsplab.akiba.process.IoTGeneralStructures",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Contains definitions of classes that are often used in firmware analysis"
    ),
    ModuleMetadata(
        moduleName = "MultiFuzz",
        mainClassPath = "org.iotsplab.akiba.process.MultiFuzz",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Run Multifuzz fuzzing, a firmware fuzzing tool"
    ),
    ModuleMetadata(
        moduleName = "ProgramInitialization",
        mainClassPath = "org.iotsplab.akiba.process.ProgramInitialization",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Initialize a Ghidra program through Ghidra's auto-analysis"
    ),
    ModuleMetadata(
        moduleName = "ProgramServer",
        mainClassPath = "org.iotsplab.akiba.process.ProgramServer",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Help find functions through addresses more quickly"
    ),
    ModuleMetadata(
        moduleName = "RBaseFind",
        mainClassPath = "org.iotsplab.akiba.process.RBaseFind",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "rbasefind runner, a rust tool to find base addresses of firmware files"
    ),
    ModuleMetadata(
        moduleName = "StartupDynamicChecker",
        mainClassPath = "org.iotsplab.akiba.process.StartupDynamicChecker",
        authors = listOf("Hornos3"),
        version = "1.1",
        briefDescription = "Check the validity of the base address and the entry point of a firmware file"
    ),
    ModuleMetadata(
        moduleName = "StringAdder",
        mainClassPath = "org.iotsplab.akiba.process.StringAdder",
        authors = listOf("Hornos3"),
        version = "1.0",
        briefDescription = "Find and define strings that may be missed by Ghidra auto-analysis"
    ),
    ModuleMetadata(
        moduleName = "StringBaseFinder",
        mainClassPath = "org.iotsplab.akiba.process.StringBaseFinder",
        authors = listOf("Hornos3"),
        version = "1.1",
        briefDescription = "Find the base address of a firmware file through string addresses matching"
    ),
)

val lc: Map<String, Configuration> = localModules.associate {
    it.moduleName to it.configuration
}

// Modules that are deprecated and will not be built
val deprecatedModules: List<String> = listOf(
    "CortexEmulator"
)

// Modules that are under development and will not be built
val underDevelopmentModules = listOf(
    "EnhancedFunctionFinder"
)

/**
 * Module → the modules it bundles, which is also the build order.
 *
 * Declared as a map instead of scattered `moduleDependency(...)` calls so the
 * graph is readable and usable without resolving any jar: a module that fails to
 * compile must not stop unrelated modules from building.
 */
val moduleDeps: Map<String, List<String>> = mapOf(
    "AddressSpaceAnalyzer" to listOf("ARMBaseFinder", "IoTGeneralStructures"),
    "ArchChecker" to listOf("ProgramInitialization"),
    "ARMBaseFinder" to listOf("IoTGeneralStructures", "ProgramServer", "StartupDynamicChecker"),
    "ConvertFirmToELF" to listOf("IoTGeneralStructures"),
    "CortexEmulator" to listOf("ARMBaseFinder"),
    "ExternalDynamicChecker" to listOf("ARMBaseFinder", "StartupDynamicChecker"),
    "FirmlineBaseChecker" to listOf("ARMBaseFinder", "StartupDynamicChecker"),
    "FirmlineOnFuzzware" to listOf("FuzzwareGateway", "FuzzwarePipeline"),
    "FirmlineOnFuzzwareReplay" to listOf("FuzzwareGateway"),
    "FirmRCA" to listOf("FuzzwareGateway", "FuzzwareReplay"),
    "FirmXRay" to listOf("ARMBaseFinder", "StartupDynamicChecker"),
    "FirmXRayOnFuzzware" to listOf("FuzzwareGateway", "FuzzwarePipeline"),
    "FirmXRayOnFuzzwareReplay" to listOf("FuzzwareGateway"),
    "FuzzwareAdmissionTest" to listOf("FuzzwareGateway"),
    "HoedurAdmissionTest" to listOf("FuzzwareGateway"),
    "MultiFuzzAdmissionTest" to listOf("FuzzwareGateway"),
    "AidFuzzerAdmissionTest" to listOf("FuzzwareGateway"),
    "P2IMRunner" to listOf("P2IMGateway"),
    "FuzzwareEmu" to listOf("FuzzwareGateway"),
    "FuzzwareGateway" to listOf("ARMBaseFinder"),
    "FuzzwarePipeline" to listOf("FuzzwareGateway"),
    "FuzzwareReplay" to listOf("FuzzwareGateway"),
    "HoedurFuzz" to listOf("FuzzwareGateway"),
    "MultiFuzz" to listOf("FuzzwareGateway", "HoedurFuzz"),
    "StartupDynamicChecker" to listOf("IoTGeneralStructures"),
)

// Add your dependencies here
dependencies {
    // Module-specified dependencies
    (lc["ConvertFirmToELF"]!!)("net.fornwall:jelf:0.10.0")
    (lc["FirmlineBaseChecker"]!!)("org.xerial:sqlite-jdbc:3.51.3.0")
    (lc["FuzzwareReplay"]!!)("org.jetbrains.kotlinx:kotlinx-serialization-json:1.10.0")
    (lc["HoedurStatistics"]!!)("com.github.luben:zstd-jni:1.5.5-7")
    (lc["HoedurStatistics"]!!)("org.yaml:snakeyaml:2.6")
    (lc["HoedurStatistics"]!!)("com.fasterxml.jackson.module:jackson-module-kotlin:2.21.2")

    // You can also add other modules as dependencies
    moduleDeps.forEach { (owner, deps) ->
        (lc[owner]!!)(moduleDependency(deps))
    }

    // public dependencies
    PublicConfiguration("org.apache.logging.log4j:log4j-api:2.25.4")
    PublicConfiguration("org.apache.logging.log4j:log4j-core:2.25.4")
    PublicConfiguration("org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.10.2")
    PublicConfiguration(project(":akiba_framework"))
    PublicConfiguration(fileTree(mapOf("dir" to "modules", "include" to listOf("*.jar"))))
    PublicConfiguration("io.ktor:ktor-server:3.4.2")
    PublicConfiguration("io.ktor:ktor-server-netty:3.4.2")
    testImplementation(kotlin("test"))
}

// If there are any finalize tasks in some modules, add them here
val finalizeTasks: Map<String, Jar.() -> Unit> = mapOf(
    // Add additional tasks here, like copying files
    "ConvertFirmToELF" to {
        from(
            project.rootDir.resolve("build/resources/ConvertFirmToELF/ELFBuilder/cmake-build-debug/ELFBuilder")) {
            into("/")
        }
    }
)

/***********************************************************************************************************************
 * MODULE DEFINITION END
 ***********************************************************************************************************************/


fun moduleDependency(modules: List<String>): ConfigurableFileCollection {
    return files(modules.map { name ->
        val metadata = localModules.first { it.moduleName == name }
        "build/libs/amod-$name-${metadata.version}.jar"
    }.toTypedArray())
}

localModules.forEach { module ->
    val globalGroup = group

    module.configuration.extendsFrom(configurations["Public"])

    sourceSets.create(module.moduleName) {
        kotlin.srcDir("src/${module.moduleName}/kotlin")

        compileClasspath += module.configuration
        runtimeClasspath += module.configuration
    }

    // Compiling needs the bundled modules' jars on the classpath, so the compile
    // task must wait for them — not just the jar task that packages them.
    val bundled = moduleDeps[module.moduleName].orEmpty()
    if (bundled.isNotEmpty()) {
        tasks.matching { it.name == "compile${module.moduleName}Kotlin" }.configureEach {
            dependsOn(bundled.map { "moduleJar-$it" })
        }
    }

    // Exclude modules that are under development
    if (underDevelopmentModules.firstOrNull { it == module.moduleName } == null
        && deprecatedModules.firstOrNull { it == module.moduleName } == null) {
        tasks.register<Jar>("moduleJar-${module.moduleName}") {
            group = globalGroup as String
            archiveBaseName.set("amod-${module.moduleName}")
            archiveVersion.set(module.version)

            duplicatesStrategy = DuplicatesStrategy.EXCLUDE

            // Build the modules this one bundles first. Ordering comes from the
            // declared graph, never from resolving their jars: a sibling that
            // fails to build must not break this task's configuration.
            dependsOn(moduleDeps[module.moduleName].orEmpty().map { "moduleJar-$it" })

            from(sourceSets[module.moduleName].output) {
                duplicatesStrategy = DuplicatesStrategy.EXCLUDE
            }

            inputs.property("akibaPackSources", packModuleSources)
            if (packModuleSources.get()) {
                from("src/${module.moduleName}/kotlin") {
                    into("sources/${module.moduleName}")
                }
            }

            // Pack all jars except Akiba and Ghidra. Resolved lazily so the
            // sibling jars exist by the time this runs.
            from({
                module.configuration.resolve()
                    .filter {
                        it.name.endsWith("jar") &&
                                // exclude all common jar
                                !configurations["Public"].contains(it) &&
                                !it.name.startsWith("amod")
                    }
                    .map { zipTree(it) }
            }) {
                duplicatesStrategy = DuplicatesStrategy.EXCLUDE
            }

            exclude("META-INF/*.RSA", "META-INF/*.SF", "META-INF/*.DSA", "**/.*/**")

            // Write dependency class names into 'META-INF/module-deps'. Written at
            // execution time: reading the manifests needs the sibling jars.
            val depFile = temporaryDir.resolve("META-INF/module-deps")
            doFirst {
                val dependencyClassNames = module.configuration.resolve()
                    .filter { it.name.startsWith("amod") }
                    .mapNotNull {
                        it.inputStream().use { stream ->
                            JarInputStream(stream).use { jarStream ->
                                jarStream.manifest?.mainAttributes?.getValue("Main-Class")
                            }
                        }
                    }
                depFile.parentFile.mkdirs()
                depFile.writeText(dependencyClassNames.joinToString("\n"))
            }
            from(depFile) { into("META-INF") }

            manifest {
                attributes["Main-Class"] = module.mainClassPath
                attributes["Module-Name"] = module.moduleName
                attributes["Module-Version"] = module.version
                attributes["Module-Author"] = module.authors.joinToString(", ")
                attributes["Module-Description"] = module.briefDescription
            }

            // Create directory `docs` and write documentation of different languages into different files
            val docsDir = temporaryDir.resolve("docs")
            docsDir.mkdirs()
            module.doc.forEach { (lang, text) ->
                docsDir.resolve("$lang.md").writeText(text)
            }

            from(docsDir) { into("docs") }

            finalizeTasks[module.moduleName]?.invoke(this)
        }
    }
}

/**
 * Every module jar, ordered by [moduleDeps] through the `dependsOn` each jar task
 * already declares.
 *
 * A module that cannot compile fails its own task (and the modules that bundle
 * it); unrelated modules still build, which is why this task only lists them
 * instead of resolving their jars to discover the order.
 */
tasks.register("moduleJar-ALL") {
    group = group
    dependsOn(
        localModules.map { "moduleJar-${it.moduleName}" }
            .filter { it in tasks.names }
    )
}

tasks.register<Zip>("bundle-zip") {
    archiveBaseName.set("akiba_modules")
    archiveVersion.set(version.toString())
    description = "Bundle all akiba module JARs into one zip file"

    val libDir = layout.buildDirectory.dir("libs")
    destinationDirectory.set(libDir)

    from(libDir) {
        include("amod-*.jar")
        exclude("amod-Test*.jar")
    }
}

tasks.test {
    useJUnitPlatform()
}

// Module sources live in their own source sets, so a test that exercises one of
// them has to see that source set's output explicitly.
sourceSets.named("test").configure {
    compileClasspath += sourceSets["AkibaArch"].output
    runtimeClasspath += sourceSets["AkibaArch"].output
    // The module links against the framework (language ids come from it), so the
    // tests need the same compile/runtime classpath the module has.
    compileClasspath += configurations["Public"]
    runtimeClasspath += configurations["Public"]
}
kotlin {
    jvmToolchain(25)
}