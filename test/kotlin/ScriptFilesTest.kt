package burp

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.io.TempDir
import java.io.File

class ScriptFilesTest {

    @Test
    fun `adds py extension when name has none`() {
        assertEquals("brute.py", ScriptFiles.withDefaultExtension("brute"))
    }

    @Test
    fun `keeps an existing extension`() {
        assertEquals("brute.py", ScriptFiles.withDefaultExtension("brute.py"))
        assertEquals("notes.txt", ScriptFiles.withDefaultExtension("notes.txt"))
    }

    @Test
    fun `trims whitespace around the name`() {
        assertEquals("brute.py", ScriptFiles.withDefaultExtension("  brute  "))
    }

    @Test
    fun `insert index keeps names sorted`() {
        val names = listOf("a.py", "c.py", "e.py")
        assertEquals(0, ScriptFiles.insertIndex(names, "0.py"))
        assertEquals(1, ScriptFiles.insertIndex(names, "b.py"))
        assertEquals(3, ScriptFiles.insertIndex(names, "z.py"))
    }

    @Test
    fun `insert index of empty list is zero`() {
        assertEquals(0, ScriptFiles.insertIndex(emptyList(), "a.py"))
    }

    @Test
    fun `file directly inside directory is detected`(@TempDir dir: File) {
        assertTrue(ScriptFiles.isDirectlyIn(File(dir, "x.py"), dir))
    }

    @Test
    fun `file in a subdirectory or elsewhere is not directly inside`(@TempDir dir: File, @TempDir other: File) {
        assertFalse(ScriptFiles.isDirectlyIn(File(File(dir, "sub"), "x.py"), dir))
        assertFalse(ScriptFiles.isDirectlyIn(File(other, "x.py"), dir))
    }
}
