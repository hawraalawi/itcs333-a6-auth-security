<?php
declare(strict_types=1);
// ITCS333 A6 — registration page.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    // 1. Validation: CSRF token first, then the fields
    $flag = true;
    $message = "";

    if (!csrf_validate($_POST['csrf_token'] ?? null)) {
        $flag = false;
        $message .= "Invalid request, please try again <br/>";
    }

    if (empty($username) || empty($password)) {
        $flag = false;
        $message .= "Some fields are empty <br/>";
    }

    if (strlen($username) < 3) {
        $flag = false;
        $message .= "Username must be at least 3 characters <br/>";
    }

    if (strlen($password) < 8) {
        $flag = false;
        $message .= "Password must be at least 8 characters <br/>";
    }

    if ($flag) {
        // 2. user_create() hashes the password with password_hash() before saving
        if (user_create($username, $password)) {
            // 3. Registered -> go to login page
            header('Location: login.php');
            exit();
        } else {
            $message = "Username already taken!";
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <form method="post" action="register.php">
    <!-- hidden CSRF token, sent with the form -->
    <input type="hidden" name="csrf_token" value="<?php echo csrf_token(); ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <p>Already have an account? <a href="login.php">Login here</a></p>

  <?php if (isset($message)) echo $message; ?>
</body></html>