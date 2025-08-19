<?php
/**
 * API افزونه user-management
 */

$action = $GLOBALS['plugin_action'] ?? '';
$data = $GLOBALS['plugin_data'] ?? [];

switch ($action) {
    case 'register':
        handleRegister($data);
        break;
        
    case 'verify-email':
        handleEmailVerification($data);
        break;
        
    case 'resend-verification':
        handleResendVerification($data);
        break;
        
    case 'login':
        handleLogin($data);
        break;
        
    case 'profile':
        handleProfile($data);
        break;
        
    case 'test':
        handleTest($data);
        break;
        
    case 'captcha':
        handleCaptcha();
        break;
        
    default:
        jsonResponse([
            'success' => false,
            'message' => 'عملیات نامعتبر: ' . $action
        ], 400);
}

function handleTest($data) {
    jsonResponse([
        'success' => true,
        'message' => 'افزونه user-management فعال است',
        'timestamp' => time()
    ]);
}

function handleCaptcha() {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    
    // تولید کد کپچای ساده
    $captcha_code = generateRandomString(5, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789');
    $_SESSION['captcha_code'] = $captcha_code;
    $_SESSION['captcha_time'] = time();
    
    // ایجاد تصویر
    $width = 120;
    $height = 40;
    $image = imagecreate($width, $height);
    
    if (!$image) {
        jsonResponse(['success' => false, 'message' => 'خطا در ایجاد تصویر']);
        return;
    }
    
    // رنگ‌ها
    $bg_color = imagecolorallocate($image, 240, 240, 240);
    $text_color = imagecolorallocate($image, 0, 0, 0);
    $noise_color = imagecolorallocate($image, 150, 150, 150);
    
    // پر کردن پس‌زمینه
    imagefill($image, 0, 0, $bg_color);
    
    // افزودن نویز
    for ($i = 0; $i < 50; $i++) {
        imagesetpixel($image, rand(0, $width), rand(0, $height), $noise_color);
    }
    
    // نوشتن متن
    $font_size = 5;
    $x = ($width - imagefontwidth($font_size) * strlen($captcha_code)) / 2;
    $y = ($height - imagefontheight($font_size)) / 2;
    imagestring($image, $font_size, $x, $y, $captcha_code, $text_color);
    
    // تبدیل به base64
    ob_start();
    imagepng($image);
    $image_data = ob_get_contents();
    ob_end_clean();
    imagedestroy($image);
    
    $base64 = base64_encode($image_data);
    
    jsonResponse([
        'success' => true,
        'captcha' => 'data:image/png;base64,' . $base64
    ]);
}

function verifyCaptcha($userInput) {
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    
    if (!isset($_SESSION['captcha_code']) || !isset($_SESSION['captcha_time'])) {
        return false;
    }
    
    // کپچا 5 دقیقه اعتبار دارد
    if (time() - $_SESSION['captcha_time'] > 300) {
        unset($_SESSION['captcha_code'], $_SESSION['captcha_time']);
        return false;
    }
    
    $isValid = strtoupper($userInput) === strtoupper($_SESSION['captcha_code']);
    
    if ($isValid) {
        unset($_SESSION['captcha_code'], $_SESSION['captcha_time']);
    }
    
    return $isValid;
}

function handleRegister($data) {
    global $db;
    
    // اعتبارسنجی کپچا
    if (empty($data['captcha'])) {
        jsonResponse([
            'success' => false,
            'message' => 'کد کپچا الزامی است'
        ], 400);
    }
    
    if (!verifyCaptcha($data['captcha'])) {
        jsonResponse([
            'success' => false,
            'message' => 'کد کپچا اشتباه است'
        ], 400);
    }
    
    // اعتبارسنجی
    if (empty($data['email']) || empty($data['password']) || empty($data['name']) || empty($data['mobile'])) {
        jsonResponse([
            'success' => false,
            'message' => 'نام، ایمیل، موبایل و رمز عبور الزامی است'
        ], 400);
    }
    
    // اعتبارسنجی ایمیل
    if (!filter_var($data['email'], FILTER_VALIDATE_EMAIL)) {
        jsonResponse([
            'success' => false,
            'message' => 'ایمیل معتبر نیست'
        ], 400);
    }
    
    // اعتبارسنجی موبایل
    if (!preg_match('/^09\d{9}$/', $data['mobile'])) {
        jsonResponse([
            'success' => false,
            'message' => 'شماره موبایل باید 11 رقم و با 09 شروع شود'
        ], 400);
    }
    
    // اعتبارسنجی رمز عبور
    if (strlen($data['password']) < 6) {
        jsonResponse([
            'success' => false,
            'message' => 'رمز عبور باید حداقل 6 کاراکتر باشد'
        ], 400);
    }
    
    try {
        // بررسی تکراری بودن ایمیل
        $stmt = $db->prepare("SELECT id FROM um_users WHERE email = ?");
        $stmt->execute([$data['email']]);
        if ($stmt->fetch()) {
            jsonResponse([
                'success' => false,
                'message' => 'این ایمیل قبلاً ثبت شده است'
            ], 400);
        }
        
        // بررسی تکراری بودن موبایل
        $stmt = $db->prepare("SELECT id FROM um_users WHERE mobile = ?");
        $stmt->execute([$data['mobile']]);
        if ($stmt->fetch()) {
            jsonResponse([
                'success' => false,
                'message' => 'این شماره موبایل قبلاً ثبت شده است'
            ], 400);
        }
        
        // تشخیص نام API key از header
        $apiKeyName = 'نامشخص';
        $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
        if (strpos($authHeader, 'Bearer ') === 0) {
            $apiKey = substr($authHeader, 7);
            $stmt = $db->prepare("SELECT name FROM api_keys WHERE key_value = ? AND status = 'active'");
            $stmt->execute([$apiKey]);
            $keyData = $stmt->fetch();
            if ($keyData) {
                $apiKeyName = $keyData['name'];
            }
        }
        
        // ایجاد کاربر با وضعیت pending
        $hashedPassword = password_hash($data['password'], PASSWORD_DEFAULT);
        $stmt = $db->prepare("
            INSERT INTO um_users (name, email, mobile, password, status, source) 
            VALUES (?, ?, ?, ?, 'pending', ?)
        ");
        
        $result = $stmt->execute([
            $data['name'],
            $data['email'],
            $data['mobile'],
            $hashedPassword,
            $apiKeyName
        ]);
        
        if ($result) {
            $userId = $db->lastInsertId();
            
            // ارسال کد تأیید
            $verificationCode = sendEmailVerification($userId, $data['email']);
            
            if ($verificationCode) {
                jsonResponse([
                    'success' => true,
                    'message' => 'ثبت‌نام انجام شد. کد تأیید: ' . $verificationCode,
                    'data' => [
                        'user_id' => $userId,
                        'email' => $data['email'],
                        'verification_required' => true,
                        'verification_code' => $verificationCode // برای تست
                    ]
                ]);
            } else {
                // حذف کاربر در صورت عدم ارسال ایمیل
                $stmt = $db->prepare("DELETE FROM um_users WHERE id = ?");
                $stmt->execute([$userId]);
                
                jsonResponse([
                    'success' => false,
                    'message' => 'خطا در ارسال ایمیل تأیید'
                ], 500);
            }
        } else {
            throw new Exception('خطا در ذخیره کاربر');
        }
        
    } catch (Exception $e) {
        if (function_exists('logError')) {
            logError('Register error: ' . $e->getMessage());
        }
        jsonResponse([
            'success' => false,
            'message' => 'خطا در ثبت‌نام: ' . $e->getMessage()
        ], 500);
    }
}

function sendEmailVerification($userId, $email) {
    global $db;
    
    try {
        // حذف کدهای قبلی
        $stmt = $db->prepare("DELETE FROM um_verification_codes WHERE user_id = ? AND type = 'email'");
        $stmt->execute([$userId]);
        
        // تولید کد تأیید
        $code = '963741'; // کد ثابت برای تست
        $expiresAt = date('Y-m-d H:i:s', time() + 3600); // 1 ساعت
        
        // ذخیره کد
        $stmt = $db->prepare("
            INSERT INTO um_verification_codes (user_id, code, type, expires_at) 
            VALUES (?, ?, 'email', ?)
        ");
        $result = $stmt->execute([$userId, $code, $expiresAt]);
        
        if (!$result) {
            throw new Exception('خطا در ذخیره کد تأیید');
        }
        
        // ارسال ایمیل (شبیه‌سازی)
        if (function_exists('logInfo')) {
            logInfo("Verification code for user $userId: $code");
        }
        
        return $code;
        
    } catch (Exception $e) {
        if (function_exists('logError')) {
            logError('Email verification error: ' . $e->getMessage());
        }
        return false;
    }
}

function handleEmailVerification($data) {
    global $db;
    
    if (empty($data['user_id']) || empty($data['code'])) {
        jsonResponse([
            'success' => false,
            'message' => 'شناسه کاربر و کد تأیید الزامی است'
        ], 400);
    }
    
    try {
        // بررسی کد تأیید با لاگ
        $stmt = $db->prepare("
            SELECT vc.*, u.name, u.email 
            FROM um_verification_codes vc
            JOIN um_users u ON vc.user_id = u.id
            WHERE vc.user_id = ? AND vc.code = ? AND vc.type = 'email' AND vc.used = 0
            ORDER BY vc.created_at DESC LIMIT 1
        ");
        $stmt->execute([$data['user_id'], $data['code']]);
        $verification = $stmt->fetch();
        
        if (!$verification) {
            // چک کنیم چه کدهایی وجود دارد
            $stmt = $db->prepare("SELECT * FROM um_verification_codes WHERE user_id = ? ORDER BY created_at DESC");
            $stmt->execute([$data['user_id']]);
            $allCodes = $stmt->fetchAll();
            
            $debugInfo = "کدهای موجود برای کاربر {$data['user_id']}: ";
            foreach ($allCodes as $codeData) {
                $debugInfo .= "کد: {$codeData['code']}, انقضا: {$codeData['expires_at']}, استفاده: {$codeData['used']}; ";
            }
            
            if (function_exists('logError')) {
                logError($debugInfo);
            }
            
            jsonResponse([
                'success' => false,
                'message' => 'کد تأیید نامعتبر یا منقضی شده است',
                'debug' => $debugInfo
            ], 400);
        }
        
        // بررسی انقضا
        if (strtotime($verification['expires_at']) < time()) {
            jsonResponse([
                'success' => false,
                'message' => 'کد تأیید منقضی شده است'
            ], 400);
        }
        
        // فعال کردن کاربر
        $stmt = $db->prepare("
            UPDATE um_users 
            SET status = 'active', email_verified = 1, email_verified_at = NOW() 
            WHERE id = ?
        ");
        $result = $stmt->execute([$data['user_id']]);
        
        if (!$result) {
            throw new Exception('خطا در فعال‌سازی کاربر');
        }
        
        // علامت‌گذاری کد به عنوان استفاده شده
        $stmt = $db->prepare("UPDATE um_verification_codes SET used = 1 WHERE id = ?");
        $stmt->execute([$verification['id']]);
        
        jsonResponse([
            'success' => true,
            'message' => 'حساب شما با موفقیت فعال شد'
        ]);
        
    } catch (Exception $e) {
        if (function_exists('logError')) {
            logError('Email verification error: ' . $e->getMessage());
        }
        jsonResponse([
            'success' => false,
            'message' => 'خطا در تأیید ایمیل: ' . $e->getMessage()
        ], 500);
    }
}

function handleResendVerification($data) {
    global $db;
    
    if (empty($data['user_id'])) {
        jsonResponse([
            'success' => false,
            'message' => 'شناسه کاربر الزامی است'
        ], 400);
    }
    
    try {
        // بررسی وجود کاربر
        $stmt = $db->prepare("SELECT email FROM um_users WHERE id = ? AND status = 'pending'");
        $stmt->execute([$data['user_id']]);
        $user = $stmt->fetch();
        
        if (!$user) {
            jsonResponse([
                'success' => false,
                'message' => 'کاربر یافت نشد یا قبلاً فعال شده است'
            ], 404);
        }
        
        // ارسال مجدد کد
        $verificationCode = sendEmailVerification($data['user_id'], $user['email']);
        
        if ($verificationCode) {
            jsonResponse([
                'success' => true,
                'message' => 'کد تأیید مجدد ارسال شد: ' . $verificationCode,
                'verification_code' => $verificationCode // برای تست
            ]);
        } else {
            jsonResponse([
                'success' => false,
                'message' => 'خطا در ارسال کد تأیید'
            ], 500);
        }
        
    } catch (Exception $e) {
        if (function_exists('logError')) {
            logError('Resend verification error: ' . $e->getMessage());
        }
        jsonResponse([
            'success' => false,
            'message' => 'خطا در ارسال مجدد: ' . $e->getMessage()
        ], 500);
    }
}

function handleLogin($data) {
    global $db;
    
    // اعتبارسنجی کپچا
    if (empty($data['captcha'])) {
        jsonResponse([
            'success' => false,
            'message' => 'کد کپچا الزامی است'
        ], 400);
    }
    
    if (!verifyCaptcha($data['captcha'])) {
        jsonResponse([
            'success' => false,
            'message' => 'کد کپچا اشتباه است'
        ], 400);
    }
    
    // اعتبارسنجی
    if (empty($data['email']) || empty($data['password'])) {
        jsonResponse([
            'success' => false,
            'message' => 'ایمیل و رمز عبور الزامی است'
        ], 400);
    }
    
    try {
        // جستجو با ایمیل یا موبایل
        $stmt = $db->prepare("SELECT * FROM um_users WHERE (email = ? OR mobile = ?)");
        $stmt->execute([$data['email'], $data['email']]);
        $user = $stmt->fetch();
        
        if (!$user) {
            jsonResponse([
                'success' => false,
                'message' => 'کاربری با این اطلاعات یافت نشد'
            ], 401);
        }
        
        if ($user['status'] === 'pending') {
            jsonResponse([
                'success' => false,
                'message' => 'حساب شما هنوز تأیید نشده است. لطفاً ایمیل خود را بررسی کنید',
                'data' => [
                    'verification_required' => true,
                    'user_id' => $user['id']
                ]
            ], 403);
        }
        
        if ($user['status'] !== 'active') {
            jsonResponse([
                'success' => false,
                'message' => 'حساب شما غیرفعال است'
            ], 403);
        }
        
        if (password_verify($data['password'], $user['password'])) {
            // بروزرسانی اطلاعات لاگین
            $stmt = $db->prepare("
                UPDATE um_users 
                SET last_login = NOW(), last_login_ip = ?, login_count = COALESCE(login_count, 0) + 1 
                WHERE id = ?
            ");
            $stmt->execute([
                $_SERVER['REMOTE_ADDR'] ?? 'unknown',
                $user['id']
            ]);
            
            // تولید JWT token
            $auth = new Auth();
            $token = $auth->generateJWT([
                'user_id' => $user['id'],
                'email' => $user['email'],
                'role' => $user['role']
            ]);
            
            jsonResponse([
                'success' => true,
                'message' => 'ورود موفق',
                'data' => [
                    'user' => [
                        'id' => $user['id'],
                        'name' => $user['name'],
                        'email' => $user['email'],
                        'mobile' => $user['mobile'],
                        'role' => $user['role']
                    ],
                    'token' => $token
                ]
            ]);
        } else {
            jsonResponse([
                'success' => false,
                'message' => 'رمز عبور اشتباه است'
            ], 401);
        }
        
    } catch (Exception $e) {
        if (function_exists('logError')) {
            logError('Login error: ' . $e->getMessage());
        }
        jsonResponse([
            'success' => false,
            'message' => 'خطا در ورود: ' . $e->getMessage()
        ], 500);
    }
}

function handleProfile($data) {
    global $db;
    
    // بررسی token
    $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (strpos($authHeader, 'Bearer ') !== 0) {
        jsonResponse([
            'success' => false,
            'message' => 'Token مورد نیاز است'
        ], 401);
    }
    
    $token = substr($authHeader, 7);
    $auth = new Auth();
    $payload = $auth->validateJWT($token);
    
    if (!$payload) {
        jsonResponse([
            'success' => false,
            'message' => 'Token نامعتبر است'
        ], 401);
    }
    
    try {
        $stmt = $db->prepare("SELECT id, name, email, mobile, role, avatar, email_verified, last_login, login_count, created_at FROM um_users WHERE id = ? AND status = 'active'");
        $stmt->execute([$payload['user_id']]);
        $user = $stmt->fetch();
        
        if ($user) {
            jsonResponse([
                'success' => true,
                'data' => $user
            ]);
        } else {
            jsonResponse([
                'success' => false,
                'message' => 'کاربر یافت نشد'
            ], 404);
        }
        
    } catch (Exception $e) {
        if (function_exists('logError')) {
            logError('Profile error: ' . $e->getMessage());
        }
        jsonResponse([
            'success' => false,
            'message' => 'خطا در دریافت پروفایل: ' . $e->getMessage()
        ], 500);
    }
}

function generateRandomString($length, $characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') {
    $randomString = '';
    for ($i = 0; $i < $length; $i++) {
        $randomString .= $characters[rand(0, strlen($characters) - 1)];
    }
    return $randomString;
}