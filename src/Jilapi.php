<?php

declare(strict_types=1);

namespace Mojahed;

/**
 * PHP wrapper for the jilapi binary.
 *
 * Usage:
 *   $j = Jilapi::setPath('/usr/local/bin/jilapi');   // or just setPath() if on PATH
 *
 *   // Symmetric
 *   $b64 = $j->encryptText('hello', 'password');
 *   $pt  = $j->decryptText($b64, 'password');
 *
 *   // Asymmetric (+ optional sender signing)
 *   $b64 = $j->encryptTextAsym('hello', './recipient.pub', './sender.priv');
 *   $pt  = $j->decryptTextAsym($b64, './recipient.priv', './sender.pub');
 *
 *   // Files
 *   $j->encryptFile('./secret.zip', 'password');
 *   $j->decryptFile('./secret.zip.jilapi', 'password');
 *
 * @see https://github.com/md-mojahed/jilapi
 */
class Jilapi
{
    /** @var string Path to the jilapi binary */
    private string $binPath;

    private function __construct(string $binPath)
    {
        $this->binPath = $binPath;
    }

    /**
     * Create a new instance pointing at the jilapi binary.
     * Pass an absolute path, or omit to assume `jilapi` is on the PATH.
     */
    public static function setPath(string $binPath = 'jilapi'): self
    {
        return new self($binPath);
    }

    /** The configured binary path. */
    public function path(): string
    {
        return $this->binPath;
    }

    // -------------------------------------------------------------------------
    // Symmetric (password) — text
    // -------------------------------------------------------------------------

    /** Encrypt a string → Base64 ciphertext. */
    public function encryptText(string $plaintext, string $key): string
    {
        return $this->run(['encrypt', '--text', $plaintext, '--key', $key], true);
    }

    /** Decrypt a Base64 ciphertext → original bytes (raw, untrimmed). */
    public function decryptText(string $base64, string $key): string
    {
        return $this->run(['decrypt', '--text', $base64, '--key', $key], false);
    }

    // -------------------------------------------------------------------------
    // Asymmetric (public/private key) — text
    // -------------------------------------------------------------------------

    /**
     * Encrypt a string to a recipient's public key.
     * Pass $signPriv (the sender's .priv) to sign the file for authenticity.
     */
    public function encryptTextAsym(string $plaintext, string $recipientPub, ?string $signPriv = null): string
    {
        $args = ['encrypt', '--text', $plaintext, '--pubkey', $recipientPub];
        if ($signPriv !== null) {
            $args[] = '--sign-privkey';
            $args[] = $signPriv;
        }
        return $this->run($args, true);
    }

    /**
     * Decrypt a Base64 ciphertext with the recipient's private key.
     * Pass $signPub to require & verify the sender's signature.
     */
    public function decryptTextAsym(string $base64, string $recipientPriv, ?string $signPub = null): string
    {
        $args = ['decrypt', '--text', $base64, '--privkey', $recipientPriv];
        if ($signPub !== null) {
            $args[] = '--sign-pubkey';
            $args[] = $signPub;
        }
        return $this->run($args, false);
    }

    // -------------------------------------------------------------------------
    // Symmetric — files
    // -------------------------------------------------------------------------

    /**
     * Encrypt a file. Returns the output path.
     */
    public function encryptFile(string $input, string $key, ?string $output = null, bool $force = false): string
    {
        $output = $output ?? $this->defaultOutput($input, 'encrypt');
        $args = ['encrypt', '--file', $input, '--key', $key, '--output', $output];
        if ($force) {
            $args[] = '--force';
        }
        $this->run($args, true);
        return $output;
    }

    /** Decrypt a file. Returns the output path. */
    public function decryptFile(string $input, string $key, ?string $output = null, bool $force = false): string
    {
        $output = $output ?? $this->defaultOutput($input, 'decrypt');
        $args = ['decrypt', '--file', $input, '--key', $key, '--output', $output];
        if ($force) {
            $args[] = '--force';
        }
        $this->run($args, true);
        return $output;
    }

    // -------------------------------------------------------------------------
    // Asymmetric — files
    // -------------------------------------------------------------------------

    /**
     * Encrypt a file to a recipient's public key. Returns the output path.
     */
    public function encryptFileAsym(
        string $input,
        string $recipientPub,
        ?string $output = null,
        ?string $signPriv = null,
        bool $force = false
    ): string {
        $output = $output ?? $this->defaultOutput($input, 'encrypt');
        $args = ['encrypt', '--file', $input, '--pubkey', $recipientPub, '--output', $output];
        if ($signPriv !== null) {
            $args[] = '--sign-privkey';
            $args[] = $signPriv;
        }
        if ($force) {
            $args[] = '--force';
        }
        $this->run($args, true);
        return $output;
    }

    /** Decrypt an asymmetric file with the recipient's private key. Returns the output path. */
    public function decryptFileAsym(
        string $input,
        string $recipientPriv,
        ?string $output = null,
        ?string $signPub = null,
        bool $force = false
    ): string {
        $output = $output ?? $this->defaultOutput($input, 'decrypt');
        $args = ['decrypt', '--file', $input, '--privkey', $recipientPriv, '--output', $output];
        if ($signPub !== null) {
            $args[] = '--sign-pubkey';
            $args[] = $signPub;
        }
        if ($force) {
            $args[] = '--force';
        }
        $this->run($args, true);
        return $output;
    }

    // -------------------------------------------------------------------------
    // Utilities
    // -------------------------------------------------------------------------

    /** Show metadata from a .jilapi file header without decrypting. */
    public function inspect(string $file): string
    {
        return $this->run(['inspect', '--file', $file], true);
    }

    /**
     * Generate a new keypair. Returns ['priv' => path, 'pub' => path].
     * If $prefix is null, files are created in the system temp directory.
     */
    public function keygen(?string $prefix = null): array
    {
        if ($prefix === null) {
            $prefix = sys_get_temp_dir() . '/jilapi_key_' . bin2hex(random_bytes(4));
        }
        $this->run(['keygen', '--out', $prefix], true);
        return ['priv' => $prefix . '.priv', 'pub' => $prefix . '.pub'];
    }

    /** jilapi version string (e.g. "jilapi version v1.0.0"). */
    public function version(): string
    {
        return $this->run(['--version'], true);
    }

    /** True if the configured binary is executable and responds to --version. */
    public function isAvailable(): bool
    {
        try {
            $this->version();
            return true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    // -------------------------------------------------------------------------
    // Internal
    // -------------------------------------------------------------------------

    /** Mirror the binary's default output-naming rules. */
    private function defaultOutput(string $input, string $mode): string
    {
        if ($mode === 'encrypt') {
            return $input . '.jilapi';
        }
        if (substr($input, -7) === '.jilapi') {
            return substr($input, 0, -7);
        }
        return $input . '.decrypted';
    }

    /**
     * Execute the binary with the given arguments via proc_open.
     *
     * @param bool $trim Strip a trailing newline from stdout (use false when
     *                   the output must be preserved byte-for-byte, e.g. decryptText).
     * @throws \RuntimeException on execution failure or non-zero exit code.
     */
    private function run(array $args, bool $trim = true): string
    {
        // Build a shell command with each argument safely escaped (binary-safe,
        // handles Unicode and special characters).
        $parts = [escapeshellarg($this->binPath)];
        foreach ($args as $arg) {
            $parts[] = escapeshellarg((string) $arg);
        }
        $shellCmd = implode(' ', $parts);

        $descriptors = [
            0 => ['pipe', 'r'], // stdin
            1 => ['pipe', 'w'], // stdout
            2 => ['pipe', 'w'], // stderr
        ];

        $process = @proc_open($shellCmd, $descriptors, $pipes);

        if (!is_resource($process)) {
            throw new \RuntimeException(
                sprintf('Failed to start jilapi binary at "%s".', $this->binPath)
            );
        }

        fclose($pipes[0]);

        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);

        fclose($pipes[1]);
        fclose($pipes[2]);

        $exitCode = proc_close($process);

        if ($exitCode !== 0) {
            // Strip cobra's "Error: " prefix and the spinner-free stderr noise.
            $msg = trim($stderr) ?: 'unknown error';
            $msg = preg_replace('/^Error:\s*/', '', $msg);
            throw new \RuntimeException(sprintf('jilapi error (exit %d): %s', $exitCode, $msg), $exitCode);
        }

        return $trim ? rtrim($stdout, "\r\n") : $stdout;
    }
}
