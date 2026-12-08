<?php
declare(strict_types=1);

/**
 * ITCS333 A6 — CSRF token helpers.
 * A token is stored in the session and required on state-changing POSTs.
 */

function csrf_token(): string
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }
    // make a new random token only if the session doesn't have one yet
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_validate(?string $token): bool
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }
    // no token sent, or no token in session -> reject
    if ($token === null || empty($_SESSION['csrf_token'])) {
        return false;
    }
    // hash_equals compares safely (timing-safe)
    return hash_equals($_SESSION['csrf_token'], $token);
}