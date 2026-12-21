package burp

import java.io.File

/** Pure helpers behind the "Save as..." button, kept free of Swing so they can be unit tested. */
object ScriptFiles {
    /** Adds ".py" unless the name already has an extension. */
    fun withDefaultExtension(name: String): String {
        val trimmed = name.trim()
        return if (File(trimmed).extension.isEmpty()) "$trimmed.py" else trimmed
    }

    /** Position at which [name] belongs in an already sorted list of file names. */
    fun insertIndex(sortedNames: List<String>, name: String): Int {
        val idx = sortedNames.indexOfFirst { it > name }
        return if (idx < 0) sortedNames.size else idx
    }

    fun isDirectlyIn(file: File, dir: File): Boolean =
        file.absoluteFile.parentFile?.canonicalFile == dir.canonicalFile
}
