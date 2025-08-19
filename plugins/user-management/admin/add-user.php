<?php
require_once __DIR__ . '/../../../config.php';
require_once __DIR__ . '/../../../core/functions.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

spl_autoload_register(function ($className) {
    $file = __DIR__ . '/../../../core/' . $className . '.php';
    if (file_exists($file)) {
        require_once $file;
    }
});

try {
    $db = Database::getInstance()->getConnection();
} catch (Exception $e) {
    die('خطا در اتصال به دیتابیس: ' . $e->getMessage());
}

$auth = new Auth();
$auth->requireAdminLogin();

$pageTitle = 'افزودن کاربر جدید';

// پردازش فرم
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $name = trim($_POST['name'] ?? '');
    $email = trim($_POST['email'] ?? '');
    $mobile = trim($_POST['mobile'] ?? '');
    $password = trim($_POST['password'] ?? '');
    $role = $_POST['role'] ?? 'user';
    
    $errors = [];
    
    // اعتبارسنجی
    if (empty($name)) $errors[] = 'نام الزامی است';
    if (empty($email) || !filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = 'ایمیل معتبر الزامی است';
    if (empty($mobile) || !preg_match('/^09\d{9}$/', $mobile)) $errors[] = 'موبایل 11 رقمی با 09 الزامی است';
    if (empty($password) || strlen($password) < 6) $errors[] = 'رمز عبور حداقل 6 کاراکتر';
    
    // بررسی تکراری
    if (empty($errors)) {
        $stmt = $db->prepare("SELECT id FROM um_users WHERE email = ? OR mobile = ?");
        $stmt->execute([$email, $mobile]);
        if ($stmt->fetch()) $errors[] = 'ایمیل یا موبایل تکراری است';
    }
    
    // ذخیره
    if (empty($errors)) {
        try {
            $stmt = $db->prepare("INSERT INTO um_users (name, email, mobile, password, role, source, status, email_verified) VALUES (?, ?, ?, ?, ?, 'admin', 'active', 1)");
            $result = $stmt->execute([$name, $email, $mobile, password_hash($password, PASSWORD_DEFAULT), $role]);
            
            if ($result) {
                setFlashMessage('success', 'کاربر با موفقیت اضافه شد');
                redirect('users.php');
            } else {
                $errors[] = 'خطا در ذخیره کاربر';
            }
        } catch (Exception $e) {
            $errors[] = 'خطا: ' . $e->getMessage();
        }
    }
    
    if (!empty($errors)) {
        setFlashMessage('error', implode('<br>', $errors));
    }
}

ob_start();
?>

<div class="d-flex justify-content-between align-items-center mb-4">
    <h1>افزودن کاربر جدید</h1>
    <a href="users.php" class="btn btn-secondary">بازگشت</a>
</div>

<div class="row justify-content-center">
    <div class="col-md-8">
        <div class="card">
            <div class="card-body">
                <form method="post">
                    <div class="row">
                        <div class="col-md-6 mb-3">
                            <label class="form-label">نام کامل <span class="text-danger">*</span></label>
                            <input type="text" name="name" class="form-control" value="<?php echo htmlspecialchars($_POST['name'] ?? ''); ?>" required>
                        </div>
                        <div class="col-md-6 mb-3">
                            <label class="form-label">ایمیل <span class="text-danger">*</span></label>
                            <input type="email" name="email" class="form-control" value="<?php echo htmlspecialchars($_POST['email'] ?? ''); ?>" required>
                        </div>
                    </div>
                    
                    <div class="row">
                        <div class="col-md-6 mb-3">
                            <label class="form-label">شماره موبایل <span class="text-danger">*</span></label>
                            <input type="text" name="mobile" class="form-control" placeholder="09123456789" value="<?php echo htmlspecialchars($_POST['mobile'] ?? ''); ?>" required>
                        </div>
                        <div class="col-md-6 mb-3">
                            <label class="form-label">نقش</label>
                            <select name="role" class="form-control">
                                <option value="user" <?php echo ($_POST['role'] ?? '') === 'user' ? 'selected' : ''; ?>>کاربر</option>
                                <option value="admin" <?php echo ($_POST['role'] ?? '') === 'admin' ? 'selected' : ''; ?>>مدیر</option>
                            </select>
                        </div>
                    </div>
                    
                    <div class="mb-3">
                        <label class="form-label">رمز عبور <span class="text-danger">*</span></label>
                        <input type="password" name="password" class="form-control" required>
                        <small class="text-muted">حداقل 6 کاراکتر</small>
                    </div>
                    
                    <div class="d-grid gap-2 d-md-flex justify-content-md-end">
                        <a href="users.php" class="btn btn-secondary">انصراف</a>
                        <button type="submit" class="btn btn-primary">ذخیره</button>
                    </div>
                </form>
            </div>
        </div>
    </div>
</div>

<?php
$content = ob_get_clean();
include __DIR__ . '/../../../admin/layout.php';
?>