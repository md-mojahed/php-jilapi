<?php

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use Mojahed\Jilapi;

// Use the binary on PATH, or override via JILAPI_BIN=/path/to/jilapi for this demo.
$j = Jilapi::setPath(getenv('JILAPI_BIN') ?: 'jilapi');

if (!$j->isAvailable()) {
    fwrite(STDERR, "jilapi binary not found. Set JILAPI_BIN=/path/to/jilapi\n");
    exit(1);
}

echo "jilapi: ", $j->version(), "\n\n";

// ---- Symmetric text ----
$b64 = $j->encryptText('hello jilapi', 's3cret-pass');
echo "encryptText  -> ", $b64, "\n";
echo "decryptText  -> ", $j->decryptText($b64, 's3cret-pass'), "\n\n";

// ---- Asymmetric text with sender signing ----
$recipient = $j->keygen();   // temp files
$sender    = $j->keygen();

$b64 = $j->encryptTextAsym('signed secret', $recipient['pub'], $sender['priv']);
echo "encryptTextAsym (signed) -> ", substr($b64, 0, 40), "...\n";
echo "decryptTextAsym (verify) -> ", $j->decryptTextAsym($b64, $recipient['priv'], $sender['pub']), "\n\n";

// ---- File encryption (symmetric) ----
file_put_contents($demo = __DIR__ . '/demo.txt', str_repeat('file content-', 10));
$enc = $j->encryptFile($demo, 'file-pass');           // -> demo.txt.jilapi
$dec = $j->decryptFile($enc, 'file-pass', $demo . '.out'); // -> demo.txt.out
echo "encryptFile -> {$enc}\n";
echo "decryptFile -> {$dec} (match: ", (file_get_contents($demo) === file_get_contents($dec) ? 'yes' : 'no'), ")\n\n";

// ---- Inspect ----
echo $j->inspect($enc), "\n";

// ---- Error handling ----
$sym = $j->encryptText('hello jilapi', 'right-pass');
try {
    $j->decryptText($sym, 'wrong-key');
} catch (\RuntimeException $e) {
    echo "Caught expected error: ", $e->getMessage(), "\n";
}

// cleanup demo artifacts
@unlink($demo);
@unlink($enc);
@unlink($dec);
@unlink($recipient['priv']);
@unlink($recipient['pub']);
@unlink($sender['priv']);
@unlink($sender['pub']);
