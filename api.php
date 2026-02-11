<?php
require __DIR__ . '/dbc.php';

header('Content-Type: application/json');

function respond(array $payload, int $status = 200): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

function get_input(): array
{
    $raw = file_get_contents('php://input');
    if (!$raw) {
        return $_POST;
    }
    $decoded = json_decode($raw, true);
    if (json_last_error() === JSON_ERROR_NONE && is_array($decoded)) {
        return $decoded;
    }
    return $_POST;
}

function require_fields(array $input, array $fields): void
{
    foreach ($fields as $field) {
        if (!array_key_exists($field, $input)) {
            respond(['ok' => false, 'error' => "Missing field: {$field}"], 422);
        }
    }
}

function generate_token(): string
{
    return bin2hex(random_bytes(32));
}

function generate_code(int $length = 6): string
{
    $digits = '';
    for ($i = 0; $i < $length; $i++) {
        $digits .= random_int(0, 9);
    }
    return $digits;
}

function token_hash(string $token): string
{
    return hash('sha256', $token);
}

function get_auth_user(PDO $pdo): array
{
    $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (!preg_match('/Bearer\s+(\S+)/', $header, $matches)) {
        respond(['ok' => false, 'error' => 'Missing auth token'], 401);
    }

    $token = $matches[1];
    $stmt = $pdo->prepare('SELECT auth_tokens.id AS token_id, auth_tokens.user_id, users.username, users.nickname, users.status_text, users.profile_picture_url
        FROM auth_tokens
        JOIN users ON users.id = auth_tokens.user_id
        WHERE auth_tokens.token_hash = :hash
        AND auth_tokens.revoked_at IS NULL
        AND auth_tokens.expires_at > NOW()
        AND users.deleted_at IS NULL');
    $stmt->execute([':hash' => token_hash($token)]);
    $user = $stmt->fetch();
    if (!$user) {
        respond(['ok' => false, 'error' => 'Invalid token'], 401);
    }
    $stmt = $pdo->prepare('UPDATE auth_tokens SET last_active_at = NOW() WHERE id = :id');
    $stmt->execute([':id' => $user['token_id']]);
    $user['token'] = $token;
    return $user;
}

function ensure_chat_admin(PDO $pdo, int $chatId, int $userId): void
{
    $stmt = $pdo->prepare('SELECT id FROM chat_members WHERE chat_id = :chat_id AND user_id = :user_id AND role = :role AND deleted_at IS NULL');
    $stmt->execute([
        ':chat_id' => $chatId,
        ':user_id' => $userId,
        ':role' => 'admin',
    ]);
    if (!$stmt->fetch()) {
        respond(['ok' => false, 'error' => 'Admin permission required'], 403);
    }
}

function ensure_membership(PDO $pdo, int $chatId, int $userId): void
{
    $stmt = $pdo->prepare('SELECT id FROM chat_members WHERE chat_id = :chat_id AND user_id = :user_id AND deleted_at IS NULL');
    $stmt->execute([
        ':chat_id' => $chatId,
        ':user_id' => $userId,
    ]);
    if (!$stmt->fetch()) {
        respond(['ok' => false, 'error' => 'User not in chat'], 403);
    }
}

function create_chat(PDO $pdo, array $user, array $input): array
{
    if (empty($input['chat_type'])) {
        respond(['ok' => false, 'error' => 'chat_type required'], 422);
    }
    $chatType = $input['chat_type'];
    $isPublic = (int)($input['is_public'] ?? 0);
    $name = $input['name'] ?? null;
    $description = $input['description'] ?? null;
    $inviteCode = $isPublic ? null : bin2hex(random_bytes(6));
    $pdo->beginTransaction();
    $stmt = $pdo->prepare('INSERT INTO chats (name, description, chat_type, is_public, invite_code, created_by) VALUES (:name, :description, :chat_type, :is_public, :invite_code, :created_by)');
    $stmt->execute([
        ':name' => $name,
        ':description' => $description,
        ':chat_type' => $chatType,
        ':is_public' => $isPublic,
        ':invite_code' => $inviteCode,
        ':created_by' => $user['user_id'],
    ]);
    $chatId = (int)$pdo->lastInsertId();
    $stmt = $pdo->prepare('INSERT INTO chat_members (chat_id, user_id, role) VALUES (:chat_id, :user_id, :role)');
    $stmt->execute([
        ':chat_id' => $chatId,
        ':user_id' => $user['user_id'],
        ':role' => 'admin',
    ]);
    if (!empty($input['member_ids']) && is_array($input['member_ids'])) {
        $stmt = $pdo->prepare('INSERT IGNORE INTO chat_members (chat_id, user_id, role) VALUES (:chat_id, :user_id, :role)');
        foreach ($input['member_ids'] as $memberId) {
            $stmt->execute([
                ':chat_id' => $chatId,
                ':user_id' => $memberId,
                ':role' => 'member',
            ]);
        }
    }
    $pdo->commit();
    return ['chat_id' => $chatId, 'invite_code' => $inviteCode];
}

$action = $_GET['action'] ?? null;
$input = get_input();
if (!$action && isset($input['action'])) {
    $action = $input['action'];
}

if (!$action) {
    respond(['ok' => false, 'error' => 'Missing action'], 400);
}

switch ($action) {
    case 'auth.register':
    case 'auth.signup':
        require_fields($input, ['username', 'password']);
        $username = trim($input['username']);
        $phone = $input['phone'] ?? null;
        $email = $input['email'] ?? null;
        $nickname = $input['nickname'] ?? $username;
        if ($username === '') {
            respond(['ok' => false, 'error' => 'Username required'], 422);
        }
        $passwordCost = (int)($config['security']['password_cost'] ?? 12);
        $passwordHash = password_hash($input['password'], PASSWORD_BCRYPT, ['cost' => $passwordCost]);
        $stmt = $pdo->prepare('INSERT INTO users (username, phone, email, password_hash, nickname) VALUES (:username, :phone, :email, :password_hash, :nickname)');
        try {
            $stmt->execute([
                ':username' => $username,
                ':phone' => $phone,
                ':email' => $email,
                ':password_hash' => $passwordHash,
                ':nickname' => $nickname,
            ]);
        } catch (PDOException $exception) {
            respond(['ok' => false, 'error' => 'Username or phone already exists'], 409);
        }
        respond(['ok' => true, 'user_id' => (int)$pdo->lastInsertId()]);
        break;

    case 'auth.login':
    case 'auth.signin':
        require_fields($input, ['username', 'password']);
        $identity = trim($input['username']);
        $stmt = $pdo->prepare('SELECT * FROM users WHERE (username = :identity OR phone = :identity OR email = :identity) AND deleted_at IS NULL');
        $stmt->execute([':identity' => $identity]);
        $user = $stmt->fetch();
        if (!$user || !password_verify($input['password'], $user['password_hash'])) {
            respond(['ok' => false, 'error' => 'Invalid credentials'], 401);
        }
        $token = generate_token();
        $remember = !empty($input['remember_me']);
        $ttl = $remember ? 60 * 60 * 24 * 30 : 60 * 60 * 24 * 7;
        $deviceId = null;
        if (!empty($input['device_name']) && !empty($input['device_type'])) {
            $deviceStmt = $pdo->prepare('INSERT INTO devices (user_id, device_name, device_type, last_active_at) VALUES (:user_id, :device_name, :device_type, NOW())');
            $deviceStmt->execute([
                ':user_id' => $user['id'],
                ':device_name' => $input['device_name'],
                ':device_type' => $input['device_type'],
            ]);
            $deviceId = (int)$pdo->lastInsertId();
        }
        $stmt = $pdo->prepare('INSERT INTO auth_tokens (user_id, token_hash, expires_at, device_id, last_active_at) VALUES (:user_id, :token_hash, FROM_UNIXTIME(:expires_at), :device_id, NOW())');
        $stmt->execute([
            ':user_id' => $user['id'],
            ':token_hash' => token_hash($token),
            ':expires_at' => time() + $ttl,
            ':device_id' => $deviceId,
        ]);
        respond([
            'ok' => true,
            'token' => $token,
            'user' => [
                'id' => (int)$user['id'],
                'username' => $user['username'],
                'nickname' => $user['nickname'],
                'status_text' => $user['status_text'],
                'profile_picture_url' => $user['profile_picture_url'],
            ],
        ]);
        break;

    case 'auth.logout':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('UPDATE auth_tokens SET revoked_at = NOW() WHERE token_hash = :hash');
        $stmt->execute([':hash' => token_hash($user['token'])]);
        respond(['ok' => true]);
        break;

    case 'auth.request_phone_confirm':
        $user = get_auth_user($pdo);
        if (empty($input['phone'])) {
            respond(['ok' => false, 'error' => 'Phone required'], 422);
        }
        $code = generate_code();
        $stmt = $pdo->prepare('INSERT INTO verification_tokens (user_id, channel, token_hash, expires_at) VALUES (:user_id, :channel, :token_hash, DATE_ADD(NOW(), INTERVAL 15 MINUTE))');
        $stmt->execute([
            ':user_id' => $user['user_id'],
            ':channel' => 'phone',
            ':token_hash' => token_hash($code),
        ]);
        $stmt = $pdo->prepare('UPDATE users SET phone = :phone WHERE id = :id');
        $stmt->execute([
            ':phone' => $input['phone'],
            ':id' => $user['user_id'],
        ]);
        respond(['ok' => true, 'code' => $code]);
        break;

    case 'auth.confirm_phone':
        require_fields($input, ['code']);
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT id FROM verification_tokens WHERE user_id = :user_id AND channel = :channel AND token_hash = :token_hash AND used_at IS NULL AND expires_at > NOW()');
        $stmt->execute([
            ':user_id' => $user['user_id'],
            ':channel' => 'phone',
            ':token_hash' => token_hash($input['code']),
        ]);
        $tokenRow = $stmt->fetch();
        if (!$tokenRow) {
            respond(['ok' => false, 'error' => 'Invalid code'], 400);
        }
        $pdo->beginTransaction();
        $stmt = $pdo->prepare('UPDATE verification_tokens SET used_at = NOW() WHERE id = :id');
        $stmt->execute([':id' => $tokenRow['id']]);
        $stmt = $pdo->prepare('UPDATE users SET phone_verified_at = NOW() WHERE id = :id');
        $stmt->execute([':id' => $user['user_id']]);
        $pdo->commit();
        respond(['ok' => true]);
        break;

    case 'auth.request_email_confirm':
        $user = get_auth_user($pdo);
        if (empty($input['email'])) {
            respond(['ok' => false, 'error' => 'Email required'], 422);
        }
        $code = generate_code();
        $stmt = $pdo->prepare('INSERT INTO verification_tokens (user_id, channel, token_hash, expires_at) VALUES (:user_id, :channel, :token_hash, DATE_ADD(NOW(), INTERVAL 15 MINUTE))');
        $stmt->execute([
            ':user_id' => $user['user_id'],
            ':channel' => 'email',
            ':token_hash' => token_hash($code),
        ]);
        $stmt = $pdo->prepare('UPDATE users SET email = :email WHERE id = :id');
        $stmt->execute([
            ':email' => $input['email'],
            ':id' => $user['user_id'],
        ]);
        respond(['ok' => true, 'code' => $code]);
        break;

    case 'auth.confirm_email':
        require_fields($input, ['code']);
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT id FROM verification_tokens WHERE user_id = :user_id AND channel = :channel AND token_hash = :token_hash AND used_at IS NULL AND expires_at > NOW()');
        $stmt->execute([
            ':user_id' => $user['user_id'],
            ':channel' => 'email',
            ':token_hash' => token_hash($input['code']),
        ]);
        $tokenRow = $stmt->fetch();
        if (!$tokenRow) {
            respond(['ok' => false, 'error' => 'Invalid code'], 400);
        }
        $pdo->beginTransaction();
        $stmt = $pdo->prepare('UPDATE verification_tokens SET used_at = NOW() WHERE id = :id');
        $stmt->execute([':id' => $tokenRow['id']]);
        $stmt = $pdo->prepare('UPDATE users SET email_verified_at = NOW() WHERE id = :id');
        $stmt->execute([':id' => $user['user_id']]);
        $pdo->commit();
        respond(['ok' => true]);
        break;

    case 'auth.request_reset':
        require_fields($input, ['username']);
        $identity = trim($input['username']);
        $stmt = $pdo->prepare('SELECT id FROM users WHERE (username = :identity OR phone = :identity OR email = :identity) AND deleted_at IS NULL');
        $stmt->execute([':identity' => $identity]);
        $user = $stmt->fetch();
        if (!$user) {
            respond(['ok' => false, 'error' => 'User not found'], 404);
        }
        $token = generate_token();
        $ttlMinutes = (int)($config['security']['reset_token_ttl_minutes'] ?? 30);
        $stmt = $pdo->prepare('INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (:user_id, :token_hash, DATE_ADD(NOW(), INTERVAL :ttl MINUTE))');
        $stmt->execute([
            ':user_id' => $user['id'],
            ':token_hash' => token_hash($token),
            ':ttl' => $ttlMinutes,
        ]);
        respond(['ok' => true, 'reset_token' => $token]);
        break;

    case 'auth.confirm_reset':
        require_fields($input, ['token', 'new_password']);
        $stmt = $pdo->prepare('SELECT * FROM password_resets WHERE token_hash = :token_hash AND used_at IS NULL AND expires_at > NOW()');
        $stmt->execute([':token_hash' => token_hash($input['token'])]);
        $reset = $stmt->fetch();
        if (!$reset) {
            respond(['ok' => false, 'error' => 'Invalid reset token'], 400);
        }
        $passwordHash = password_hash($input['new_password'], PASSWORD_BCRYPT);
        $pdo->beginTransaction();
        $stmt = $pdo->prepare('UPDATE users SET password_hash = :password_hash WHERE id = :user_id');
        $stmt->execute([
            ':password_hash' => $passwordHash,
            ':user_id' => $reset['user_id'],
        ]);
        $stmt = $pdo->prepare('UPDATE password_resets SET used_at = NOW() WHERE id = :id');
        $stmt->execute([':id' => $reset['id']]);
        $pdo->commit();
        respond(['ok' => true]);
        break;

    case 'profile.update':
        $user = get_auth_user($pdo);
        $nickname = $input['nickname'] ?? null;
        $status = $input['status_text'] ?? null;
        $profilePicture = $input['profile_picture_url'] ?? null;
        $bio = $input['bio'] ?? null;
        $stmt = $pdo->prepare('UPDATE users SET nickname = :nickname, status_text = :status_text, profile_picture_url = :profile_picture_url, bio = :bio WHERE id = :id');
        $stmt->execute([
            ':nickname' => $nickname,
            ':status_text' => $status,
            ':profile_picture_url' => $profilePicture,
            ':bio' => $bio,
            ':id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'user.get':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT id, username, phone, email, nickname, status_text, profile_picture_url, bio, phone_verified_at, email_verified_at FROM users WHERE id = :id AND deleted_at IS NULL');
        $stmt->execute([':id' => $user['user_id']]);
        respond(['ok' => true, 'user' => $stmt->fetch()]);
        break;

    case 'user.update':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('UPDATE users SET nickname = :nickname, status_text = :status_text, profile_picture_url = :profile_picture_url, bio = :bio WHERE id = :id');
        $stmt->execute([
            ':nickname' => $input['nickname'] ?? null,
            ':status_text' => $input['status_text'] ?? null,
            ':profile_picture_url' => $input['profile_picture_url'] ?? null,
            ':bio' => $input['bio'] ?? null,
            ':id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'user.delete':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('UPDATE users SET deleted_at = NOW() WHERE id = :id');
        $stmt->execute([':id' => $user['user_id']]);
        respond(['ok' => true]);
        break;

    case 'session.list':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT id, device_id, expires_at, created_at, revoked_at, last_active_at FROM auth_tokens WHERE user_id = :user_id');
        $stmt->execute([':user_id' => $user['user_id']]);
        respond(['ok' => true, 'sessions' => $stmt->fetchAll()]);
        break;

    case 'session.remove':
        $user = get_auth_user($pdo);
        require_fields($input, ['session_id']);
        $stmt = $pdo->prepare('UPDATE auth_tokens SET revoked_at = NOW() WHERE id = :id AND user_id = :user_id');
        $stmt->execute([
            ':id' => $input['session_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'device.list':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT id, device_name, device_type, last_active_at, created_at FROM devices WHERE user_id = :user_id AND deleted_at IS NULL');
        $stmt->execute([':user_id' => $user['user_id']]);
        respond(['ok' => true, 'devices' => $stmt->fetchAll()]);
        break;

    case 'device.remove':
        $user = get_auth_user($pdo);
        require_fields($input, ['device_id']);
        $stmt = $pdo->prepare('UPDATE devices SET deleted_at = NOW() WHERE id = :id AND user_id = :user_id');
        $stmt->execute([
            ':id' => $input['device_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'contact.create':
        $user = get_auth_user($pdo);
        require_fields($input, ['contact_user_id']);
        $stmt = $pdo->prepare('INSERT IGNORE INTO contacts (user_id, contact_user_id, nickname) VALUES (:user_id, :contact_user_id, :nickname)');
        $stmt->execute([
            ':user_id' => $user['user_id'],
            ':contact_user_id' => $input['contact_user_id'],
            ':nickname' => $input['nickname'] ?? null,
        ]);
        respond(['ok' => true]);
        break;

    case 'contact.list':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT contacts.*, users.username, users.nickname AS user_nickname FROM contacts JOIN users ON users.id = contacts.contact_user_id WHERE contacts.user_id = :user_id AND contacts.deleted_at IS NULL');
        $stmt->execute([':user_id' => $user['user_id']]);
        respond(['ok' => true, 'contacts' => $stmt->fetchAll()]);
        break;

    case 'contact.update':
        $user = get_auth_user($pdo);
        require_fields($input, ['contact_user_id']);
        $stmt = $pdo->prepare('UPDATE contacts SET nickname = :nickname WHERE user_id = :user_id AND contact_user_id = :contact_user_id');
        $stmt->execute([
            ':nickname' => $input['nickname'] ?? null,
            ':user_id' => $user['user_id'],
            ':contact_user_id' => $input['contact_user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'contact.delete':
        $user = get_auth_user($pdo);
        require_fields($input, ['contact_user_id']);
        $stmt = $pdo->prepare('UPDATE contacts SET deleted_at = NOW() WHERE user_id = :user_id AND contact_user_id = :contact_user_id');
        $stmt->execute([
            ':user_id' => $user['user_id'],
            ':contact_user_id' => $input['contact_user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'addressbook.create':
        $user = get_auth_user($pdo);
        require_fields($input, ['name']);
        $stmt = $pdo->prepare('INSERT INTO address_book (user_id, name, phone, email, notes) VALUES (:user_id, :name, :phone, :email, :notes)');
        $stmt->execute([
            ':user_id' => $user['user_id'],
            ':name' => $input['name'],
            ':phone' => $input['phone'] ?? null,
            ':email' => $input['email'] ?? null,
            ':notes' => $input['notes'] ?? null,
        ]);
        respond(['ok' => true, 'address_id' => (int)$pdo->lastInsertId()]);
        break;

    case 'addressbook.list':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT * FROM address_book WHERE user_id = :user_id AND deleted_at IS NULL');
        $stmt->execute([':user_id' => $user['user_id']]);
        respond(['ok' => true, 'addresses' => $stmt->fetchAll()]);
        break;

    case 'addressbook.update':
        $user = get_auth_user($pdo);
        require_fields($input, ['address_id']);
        $stmt = $pdo->prepare('UPDATE address_book SET name = :name, phone = :phone, email = :email, notes = :notes WHERE id = :id AND user_id = :user_id');
        $stmt->execute([
            ':name' => $input['name'] ?? null,
            ':phone' => $input['phone'] ?? null,
            ':email' => $input['email'] ?? null,
            ':notes' => $input['notes'] ?? null,
            ':id' => $input['address_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'addressbook.delete':
        $user = get_auth_user($pdo);
        require_fields($input, ['address_id']);
        $stmt = $pdo->prepare('UPDATE address_book SET deleted_at = NOW() WHERE id = :id AND user_id = :user_id');
        $stmt->execute([
            ':id' => $input['address_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'notification.create':
        $user = get_auth_user($pdo);
        require_fields($input, ['title']);
        $stmt = $pdo->prepare('INSERT INTO notifications (user_id, title, body, data) VALUES (:user_id, :title, :body, :data)');
        $stmt->execute([
            ':user_id' => $user['user_id'],
            ':title' => $input['title'],
            ':body' => $input['body'] ?? null,
            ':data' => isset($input['data']) ? json_encode($input['data'], JSON_UNESCAPED_UNICODE) : null,
        ]);
        respond(['ok' => true]);
        break;

    case 'notification.list':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT * FROM notifications WHERE user_id = :user_id AND deleted_at IS NULL ORDER BY created_at DESC');
        $stmt->execute([':user_id' => $user['user_id']]);
        respond(['ok' => true, 'notifications' => $stmt->fetchAll()]);
        break;

    case 'notification.read':
        $user = get_auth_user($pdo);
        require_fields($input, ['notification_id']);
        $stmt = $pdo->prepare('UPDATE notifications SET read_at = NOW() WHERE id = :id AND user_id = :user_id');
        $stmt->execute([
            ':id' => $input['notification_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'chat.create':
        $user = get_auth_user($pdo);
        $result = create_chat($pdo, $user, $input);
        respond(['ok' => true] + $result);
        break;

    case 'group.create':
        $user = get_auth_user($pdo);
        $input['chat_type'] = 'group';
        $result = create_chat($pdo, $user, $input);
        respond(['ok' => true] + $result);
        break;

    case 'channel.create':
        $user = get_auth_user($pdo);
        $input['chat_type'] = 'channel';
        $result = create_chat($pdo, $user, $input);
        respond(['ok' => true] + $result);
        break;

    case 'room.create':
        $user = get_auth_user($pdo);
        $input['chat_type'] = 'room';
        $input['is_public'] = $input['is_public'] ?? 1;
        $result = create_chat($pdo, $user, $input);
        respond(['ok' => true] + $result);
        break;

    case 'chat.start':
        $user = get_auth_user($pdo);
        require_fields($input, ['other_user_id']);
        $pdo->beginTransaction();
        $stmt = $pdo->prepare('INSERT INTO chats (chat_type, is_public, created_by) VALUES (:chat_type, 0, :created_by)');
        $stmt->execute([
            ':chat_type' => 'private',
            ':created_by' => $user['user_id'],
        ]);
        $chatId = (int)$pdo->lastInsertId();
        $stmt = $pdo->prepare('INSERT INTO chat_members (chat_id, user_id, role) VALUES (:chat_id, :user_id, :role)');
        $stmt->execute([
            ':chat_id' => $chatId,
            ':user_id' => $user['user_id'],
            ':role' => 'member',
        ]);
        $stmt->execute([
            ':chat_id' => $chatId,
            ':user_id' => $input['other_user_id'],
            ':role' => 'member',
        ]);
        $pdo->commit();
        respond(['ok' => true, 'chat_id' => $chatId]);
        break;

    case 'chat.update':
        $user = get_auth_user($pdo);
        require_fields($input, ['chat_id']);
        ensure_chat_admin($pdo, (int)$input['chat_id'], (int)$user['user_id']);
        $stmt = $pdo->prepare('UPDATE chats SET name = :name, description = :description, is_public = :is_public WHERE id = :id AND deleted_at IS NULL');
        $stmt->execute([
            ':name' => $input['name'] ?? null,
            ':description' => $input['description'] ?? null,
            ':is_public' => (int)($input['is_public'] ?? 0),
            ':id' => $input['chat_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'chat.delete':
    case 'chat.remove':
        $user = get_auth_user($pdo);
        require_fields($input, ['chat_id']);
        ensure_chat_admin($pdo, (int)$input['chat_id'], (int)$user['user_id']);
        $stmt = $pdo->prepare('UPDATE chats SET deleted_at = NOW() WHERE id = :id');
        $stmt->execute([':id' => $input['chat_id']]);
        respond(['ok' => true]);
        break;

    case 'chat.add_member':
        $user = get_auth_user($pdo);
        require_fields($input, ['chat_id', 'user_id']);
        ensure_chat_admin($pdo, (int)$input['chat_id'], (int)$user['user_id']);
        $stmt = $pdo->prepare('INSERT IGNORE INTO chat_members (chat_id, user_id, role) VALUES (:chat_id, :user_id, :role)');
        $stmt->execute([
            ':chat_id' => $input['chat_id'],
            ':user_id' => $input['user_id'],
            ':role' => $input['role'] ?? 'member',
        ]);
        respond(['ok' => true]);
        break;

    case 'chat.remove_member':
        $user = get_auth_user($pdo);
        require_fields($input, ['chat_id', 'user_id']);
        ensure_chat_admin($pdo, (int)$input['chat_id'], (int)$user['user_id']);
        $stmt = $pdo->prepare('UPDATE chat_members SET deleted_at = NOW(), left_at = NOW() WHERE chat_id = :chat_id AND user_id = :user_id');
        $stmt->execute([
            ':chat_id' => $input['chat_id'],
            ':user_id' => $input['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'chat.invite_link':
        $user = get_auth_user($pdo);
        require_fields($input, ['chat_id']);
        ensure_chat_admin($pdo, (int)$input['chat_id'], (int)$user['user_id']);
        $inviteCode = bin2hex(random_bytes(6));
        $stmt = $pdo->prepare('UPDATE chats SET invite_code = :invite_code WHERE id = :id');
        $stmt->execute([
            ':invite_code' => $inviteCode,
            ':id' => $input['chat_id'],
        ]);
        respond(['ok' => true, 'invite_code' => $inviteCode]);
        break;

    case 'chat.join':
        $user = get_auth_user($pdo);
        require_fields($input, ['invite_code']);
        $stmt = $pdo->prepare('SELECT id FROM chats WHERE invite_code = :invite_code AND deleted_at IS NULL');
        $stmt->execute([':invite_code' => $input['invite_code']]);
        $chat = $stmt->fetch();
        if (!$chat) {
            respond(['ok' => false, 'error' => 'Invalid invite code'], 404);
        }
        $stmt = $pdo->prepare('INSERT IGNORE INTO chat_members (chat_id, user_id, role) VALUES (:chat_id, :user_id, :role)');
        $stmt->execute([
            ':chat_id' => $chat['id'],
            ':user_id' => $user['user_id'],
            ':role' => 'member',
        ]);
        respond(['ok' => true, 'chat_id' => (int)$chat['id']]);
        break;

    case 'chat.list':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT chats.* FROM chats
            JOIN chat_members ON chat_members.chat_id = chats.id
            WHERE chat_members.user_id = :user_id
            AND chats.deleted_at IS NULL
            AND chat_members.deleted_at IS NULL');
        $stmt->execute([':user_id' => $user['user_id']]);
        respond(['ok' => true, 'chats' => $stmt->fetchAll()]);
        break;

    case 'chat.leave':
        $user = get_auth_user($pdo);
        require_fields($input, ['chat_id']);
        $stmt = $pdo->prepare('UPDATE chat_members SET left_at = NOW(), deleted_at = NOW() WHERE chat_id = :chat_id AND user_id = :user_id');
        $stmt->execute([
            ':chat_id' => $input['chat_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'message.send':
        $user = get_auth_user($pdo);
        require_fields($input, ['chat_id', 'message_type']);
        ensure_membership($pdo, (int)$input['chat_id'], (int)$user['user_id']);
        $body = $input['body'] ?? null;
        $metadata = $input['metadata'] ?? null;
        $stmt = $pdo->prepare('INSERT INTO messages (chat_id, user_id, body, message_type, reply_to_id, forwarded_from_id, metadata) VALUES (:chat_id, :user_id, :body, :message_type, :reply_to_id, :forwarded_from_id, :metadata)');
        $stmt->execute([
            ':chat_id' => $input['chat_id'],
            ':user_id' => $user['user_id'],
            ':body' => $body,
            ':message_type' => $input['message_type'],
            ':reply_to_id' => $input['reply_to_id'] ?? null,
            ':forwarded_from_id' => $input['forwarded_from_id'] ?? null,
            ':metadata' => $metadata ? json_encode($metadata, JSON_UNESCAPED_UNICODE) : null,
        ]);
        $messageId = (int)$pdo->lastInsertId();
        if (!empty($input['attachments']) && is_array($input['attachments'])) {
            $attachStmt = $pdo->prepare('INSERT INTO message_attachments (message_id, attachment_type, file_url, file_name, file_size, metadata) VALUES (:message_id, :attachment_type, :file_url, :file_name, :file_size, :metadata)');
            foreach ($input['attachments'] as $attachment) {
                $attachStmt->execute([
                    ':message_id' => $messageId,
                    ':attachment_type' => $attachment['attachment_type'] ?? 'file',
                    ':file_url' => $attachment['file_url'] ?? '',
                    ':file_name' => $attachment['file_name'] ?? null,
                    ':file_size' => $attachment['file_size'] ?? null,
                    ':metadata' => isset($attachment['metadata']) ? json_encode($attachment['metadata'], JSON_UNESCAPED_UNICODE) : null,
                ]);
            }
        }
        respond(['ok' => true, 'message_id' => $messageId]);
        break;

    case 'message.forward':
        $user = get_auth_user($pdo);
        require_fields($input, ['chat_id', 'forwarded_from_id']);
        ensure_membership($pdo, (int)$input['chat_id'], (int)$user['user_id']);
        $stmt = $pdo->prepare('INSERT INTO messages (chat_id, user_id, body, message_type, forwarded_from_id, metadata) VALUES (:chat_id, :user_id, :body, :message_type, :forwarded_from_id, :metadata)');
        $stmt->execute([
            ':chat_id' => $input['chat_id'],
            ':user_id' => $user['user_id'],
            ':body' => $input['body'] ?? null,
            ':message_type' => $input['message_type'] ?? 'forward',
            ':forwarded_from_id' => $input['forwarded_from_id'],
            ':metadata' => isset($input['metadata']) ? json_encode($input['metadata'], JSON_UNESCAPED_UNICODE) : null,
        ]);
        respond(['ok' => true, 'message_id' => (int)$pdo->lastInsertId()]);
        break;

    case 'message.list':
        $user = get_auth_user($pdo);
        require_fields($input, ['chat_id']);
        ensure_membership($pdo, (int)$input['chat_id'], (int)$user['user_id']);
        $stmt = $pdo->prepare('SELECT messages.*, users.nickname AS sender_nickname
            FROM messages
            JOIN users ON users.id = messages.user_id
            WHERE messages.chat_id = :chat_id AND messages.deleted_at IS NULL
            ORDER BY messages.created_at DESC
            LIMIT 200');
        $stmt->execute([':chat_id' => $input['chat_id']]);
        respond(['ok' => true, 'messages' => $stmt->fetchAll()]);
        break;

    case 'message.update':
        $user = get_auth_user($pdo);
        require_fields($input, ['message_id']);
        $stmt = $pdo->prepare('UPDATE messages SET body = :body, metadata = :metadata WHERE id = :message_id AND user_id = :user_id AND deleted_at IS NULL');
        $stmt->execute([
            ':body' => $input['body'] ?? null,
            ':metadata' => isset($input['metadata']) ? json_encode($input['metadata'], JSON_UNESCAPED_UNICODE) : null,
            ':message_id' => $input['message_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'message.delete':
    case 'message.remove':
        $user = get_auth_user($pdo);
        require_fields($input, ['message_id']);
        $stmt = $pdo->prepare('UPDATE messages SET deleted_at = NOW() WHERE id = :message_id AND user_id = :user_id');
        $stmt->execute([
            ':message_id' => $input['message_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'message.react':
        $user = get_auth_user($pdo);
        require_fields($input, ['message_id', 'reaction']);
        $stmt = $pdo->prepare('INSERT IGNORE INTO message_reactions (message_id, user_id, reaction) VALUES (:message_id, :user_id, :reaction)');
        $stmt->execute([
            ':message_id' => $input['message_id'],
            ':user_id' => $user['user_id'],
            ':reaction' => $input['reaction'],
        ]);
        respond(['ok' => true]);
        break;

    case 'message.save':
        $user = get_auth_user($pdo);
        require_fields($input, ['message_id']);
        $stmt = $pdo->prepare('INSERT IGNORE INTO message_saves (message_id, user_id) VALUES (:message_id, :user_id)');
        $stmt->execute([
            ':message_id' => $input['message_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'message.unsave':
        $user = get_auth_user($pdo);
        require_fields($input, ['message_id']);
        $stmt = $pdo->prepare('UPDATE message_saves SET deleted_at = NOW() WHERE message_id = :message_id AND user_id = :user_id');
        $stmt->execute([
            ':message_id' => $input['message_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'message.saved':
        $user = get_auth_user($pdo);
        $stmt = $pdo->prepare('SELECT messages.* FROM message_saves JOIN messages ON messages.id = message_saves.message_id WHERE message_saves.user_id = :user_id AND message_saves.deleted_at IS NULL');
        $stmt->execute([':user_id' => $user['user_id']]);
        respond(['ok' => true, 'messages' => $stmt->fetchAll()]);
        break;

    case 'search':
        $user = get_auth_user($pdo);
        require_fields($input, ['query']);
        $term = '%' . $input['query'] . '%';
        $userStmt = $pdo->prepare('SELECT id, username, nickname FROM users WHERE deleted_at IS NULL AND (username LIKE :term OR nickname LIKE :term)');
        $userStmt->execute([':term' => $term]);
        $chatStmt = $pdo->prepare('SELECT id, name, chat_type FROM chats WHERE deleted_at IS NULL AND name LIKE :term');
        $chatStmt->execute([':term' => $term]);
        respond(['ok' => true, 'users' => $userStmt->fetchAll(), 'chats' => $chatStmt->fetchAll()]);
        break;

    case 'file.upload':
        $user = get_auth_user($pdo);
        if (empty($_FILES['file'])) {
            respond(['ok' => false, 'error' => 'File required'], 422);
        }
        $uploadDir = __DIR__ . '/uploads';
        if (!is_dir($uploadDir)) {
            mkdir($uploadDir, 0755, true);
        }
        $file = $_FILES['file'];
        $safeName = uniqid('upload_', true) . '_' . basename($file['name']);
        $targetPath = $uploadDir . '/' . $safeName;
        if (!move_uploaded_file($file['tmp_name'], $targetPath)) {
            respond(['ok' => false, 'error' => 'Upload failed'], 500);
        }
        $fileUrl = '/uploads/' . $safeName;
        respond(['ok' => true, 'file_url' => $fileUrl, 'file_name' => $file['name'], 'file_size' => $file['size']]);
        break;

    case 'file.download':
        require_fields($input, ['file_url']);
        $normalizedUrl = '/' . ltrim((string)$input['file_url'], '/');
        if (strpos($normalizedUrl, '/uploads/') !== 0) {
            respond(['ok' => false, 'error' => 'Invalid file path'], 400);
        }
        $path = realpath(__DIR__ . $normalizedUrl);
        $uploadRoot = realpath(__DIR__ . '/uploads');
        if ($path === false || $uploadRoot === false || strpos($path, $uploadRoot) !== 0 || !is_file($path)) {
            respond(['ok' => false, 'error' => 'File not found'], 404);
        }
        respond(['ok' => true, 'file_url' => $normalizedUrl, 'file_name' => basename($path)]);
        break;

    case 'meeting.start':
        $user = get_auth_user($pdo);
        $inviteCode = bin2hex(random_bytes(6));
        $stmt = $pdo->prepare('INSERT INTO meetings (chat_id, host_id, title, invite_code, started_at) VALUES (:chat_id, :host_id, :title, :invite_code, NOW())');
        $stmt->execute([
            ':chat_id' => $input['chat_id'] ?? null,
            ':host_id' => $user['user_id'],
            ':title' => $input['title'] ?? null,
            ':invite_code' => $inviteCode,
        ]);
        $meetingId = (int)$pdo->lastInsertId();
        $stmt = $pdo->prepare('INSERT INTO meeting_participants (meeting_id, user_id) VALUES (:meeting_id, :user_id)');
        $stmt->execute([
            ':meeting_id' => $meetingId,
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true, 'meeting_id' => $meetingId, 'invite_code' => $inviteCode]);
        break;

    case 'meeting.join':
        $user = get_auth_user($pdo);
        require_fields($input, ['invite_code']);
        $stmt = $pdo->prepare('SELECT id FROM meetings WHERE invite_code = :invite_code AND deleted_at IS NULL');
        $stmt->execute([':invite_code' => $input['invite_code']]);
        $meeting = $stmt->fetch();
        if (!$meeting) {
            respond(['ok' => false, 'error' => 'Meeting not found'], 404);
        }
        $stmt = $pdo->prepare('INSERT IGNORE INTO meeting_participants (meeting_id, user_id) VALUES (:meeting_id, :user_id)');
        $stmt->execute([
            ':meeting_id' => $meeting['id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true, 'meeting_id' => (int)$meeting['id']]);
        break;

    case 'meeting.leave':
        $user = get_auth_user($pdo);
        require_fields($input, ['meeting_id']);
        $stmt = $pdo->prepare('UPDATE meeting_participants SET left_at = NOW(), deleted_at = NOW() WHERE meeting_id = :meeting_id AND user_id = :user_id');
        $stmt->execute([
            ':meeting_id' => $input['meeting_id'],
            ':user_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    case 'meeting.end':
        $user = get_auth_user($pdo);
        require_fields($input, ['meeting_id']);
        $stmt = $pdo->prepare('UPDATE meetings SET ended_at = NOW(), deleted_at = NOW() WHERE id = :id AND host_id = :host_id');
        $stmt->execute([
            ':id' => $input['meeting_id'],
            ':host_id' => $user['user_id'],
        ]);
        respond(['ok' => true]);
        break;

    default:
        respond(['ok' => false, 'error' => 'Unknown action'], 400);
}
