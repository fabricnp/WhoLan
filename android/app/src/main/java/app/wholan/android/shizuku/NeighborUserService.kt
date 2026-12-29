package app.wholan.android.shizuku

import androidx.annotation.Keep
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/**
 * Privileged Shizuku UserService exposing strictly bounded ARP/NDP neighbor reads.
 *
 * Uses an implicit no-arg primary constructor as required by Shizuku, executes only
 * the fixed `ip neigh show` command without shell interpolation, enforces a 2-second
 * wall-clock timeout and 64 KB output ceiling, and terminates cleanly on destroy.
 */
@Keep
class NeighborUserService : INeighborService.Stub() {

    override fun readIpNeigh(): String {
        return try {
            executeIpNeighShow()
        } catch (_: Throwable) {
            ""
        }
    }

    override fun destroy() {
        exitProcess(0)
    }

    private fun executeIpNeighShow(): String {
        val process = ProcessBuilder(IP_BINARY, NEIGH_SUBCOMMAND, SHOW_ARG)
            .redirectErrorStream(false)
            .start()

        try {
            runCatching { process.outputStream.close() }

            val stdoutBuffer = ByteArrayOutputStream(DEFAULT_BUFFER_CAPACITY)
            var overflowed = false

            val stdoutReader = Thread({
                runCatching {
                    overflowed = readBounded(process.inputStream, stdoutBuffer, MAX_OUTPUT_BYTES)
                }
            }, "wholan-ip-neigh-stdout").apply {
                isDaemon = true
                start()
            }

            val stderrDrainer = Thread({
                runCatching {
                    drainBounded(process.errorStream, MAX_STDERR_DISCARD_BYTES)
                }
            }, "wholan-ip-neigh-stderr").apply {
                isDaemon = true
                start()
            }

            val completed = process.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            if (!completed) {
                process.destroyForcibly()
                stdoutReader.join(READER_JOIN_TIMEOUT_MS)
                stderrDrainer.join(READER_JOIN_TIMEOUT_MS)
                return ""
            }

            stdoutReader.join(READER_JOIN_TIMEOUT_MS)
            stderrDrainer.join(READER_JOIN_TIMEOUT_MS)

            val exitCode = runCatching { process.exitValue() }.getOrDefault(-1)
            val bytes = stdoutBuffer.toByteArray()
            if (exitCode != 0 && bytes.isEmpty()) {
                return ""
            }

            val raw = String(bytes, StandardCharsets.UTF_8)
            return if (overflowed) trimTrailingPartialLine(raw) else raw
        } finally {
            runCatching { process.destroyForcibly() }
        }
    }

    companion object {
        private const val IP_BINARY = "ip"
        private const val NEIGH_SUBCOMMAND = "neigh"
        private const val SHOW_ARG = "show"

        private const val COMMAND_TIMEOUT_SECONDS = 2L
        private const val READER_JOIN_TIMEOUT_MS = 250L
        private const val MAX_OUTPUT_BYTES = 64 * 1024
        private const val MAX_STDERR_DISCARD_BYTES = 4 * 1024
        private const val DEFAULT_BUFFER_CAPACITY = 4096

        private fun readBounded(
            stream: InputStream,
            output: ByteArrayOutputStream,
            maxBytes: Int,
        ): Boolean {
            val chunk = ByteArray(2048)
            var remaining = maxBytes
            var overflowed = false
            stream.use { input ->
                while (remaining > 0) {
                    val toRead = minOf(chunk.size, remaining)
                    val read = input.read(chunk, 0, toRead)
                    if (read <= 0) break
                    output.write(chunk, 0, read)
                    remaining -= read
                }
                if (remaining == 0 && input.read() != -1) {
                    overflowed = true
                }
            }
            return overflowed
        }

        private fun drainBounded(stream: InputStream, maxBytes: Int) {
            val chunk = ByteArray(1024)
            var remaining = maxBytes
            stream.use { input ->
                while (remaining > 0) {
                    val read = input.read(chunk, 0, minOf(chunk.size, remaining))
                    if (read <= 0) break
                    remaining -= read
                }
            }
        }

        private fun trimTrailingPartialLine(text: String): String {
            val lastNewline = text.lastIndexOf('\n')
            return if (lastNewline >= 0) text.substring(0, lastNewline) else text
        }
    }
}
