<?php
declare(strict_types=1);
// ITCS333 A6 — login page.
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

    if ($flag) {
        // 2. Find the user, then compare the typed password with the stored hash
        $user = user_find($username);

        if ($user && password_verify($password, $user['password_hash'])) {
            // 3. New session id after login (protects against session fixation)
            session_regenerate_id(true);

            // 4. Save who is logged in (never the password)
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['username'] = $user['username'];

            header('Location: dashboard.php');
            exit();
        } else {
            $message = "Invalid username or password!";
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <form method="post" action="login.php">
    <!-- hidden CSRF token, sent with the form -->
    <input type="hidden" name="csrf_token" value="<?php echo csrf_token(); ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
  <p>No account? <a href="register.php">Register here</a></p>

  <?php if (isset($message)) echo $message; ?>
</body></html>