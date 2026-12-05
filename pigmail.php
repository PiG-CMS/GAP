<?php
/*
 * 🐷 GAP2P — Галактическая почта. Ядро v1.11
 * пинг • приём • вход • чтение • отправка • контакты • группы-Б
 * v1.2 — кириллические адреса: красивый показ, пуникод для транспорта
 * v1.3 — книга контактов, пинг перед вылетом, отправка вслепую
 * v1.4 — вкладка «Контакты», выбор адресата кликом, светлая палитра
 * v1.5 — группы (вариант Б): хост-планета, приглашения по ссылке,
 *         заявки, выход, предисловие + история новичку, чат-лента
 * v1.6 — дверь с одобрением работает честно: ожидание, отказ 403,
 *         личные и общественные контакты (публичная доска ?action=directory)
 * v1.7 — сообщения хоста в группу больше не теряются: реплика хоста идёт
 *         в архив и участникам напрямую; ответ отправителю — до раздачи копий
 * v1.8 — терпеливый разбор ссылок (хвост /pigmail.php, обрыв домена),
 *         имена чатов сами подтягиваются из писем (gname), ссылка несёт
 *         название, кнопка «✖ забыть» убирает чат из личной книги
 * v1.9 — импорт контактов списком: по одному в строке (можно с именем
 *         через «|» для доски), личные или на общественную доску
 * v1.10 — вкладка «Пользователи» для админа: создать ящик, список,
 *         удаление (пароль сразу в хэш; admin не удаляется)
 * v1.11 — отписка при отказе: конверт gdeny летит просителю, снимает
 *         «⏳ ждём одобрения» и показывает мягкое «🚪 дверь закрыта»;
 *         отказ признаётся только от планеты-хоста (сверка с книгой
 *         чатов), папка данных закрывается .htaccess от прямых ссылок
 * v1.11.1 — пинг называет причину отказа прямо на экране; заявка не врёт:
 *           «ждём одобрения» ставится только если конверт реально улетел,
 *           при пинг-отказе — повтор с галочкой «всё равно отправить»
 * v1.11.2 — транспорт представляется агентом GAP2P/1.11.2 (пустой UA
 *           встречается антибот-фильтрами хостингов молчаливой 404-кой)
 * v1.11.5 — фикс парсера ссылки: dirname съедал папку пути (/gap),
           заявка уходила на домен без пути — честная 404 на живой планете
 * v1.11.6 — пересмотр сессии: ящик из старой сессии, стёртый
           переустановкой, больше не работает призраком — вход заново
 * v1.11.4 — критичный фикс: gap_ping возвращал индексный массив, а gap_send
 *           читал ключи ok/err — в PHP 8 пинг «падал» всегда, даже на живой
 *           планете; сравнение свой/чужой теперь только через gap_ascii_host;
 *           на странице установки — предупреждение для владельцев Nginx
 * v1.11.3 — свой пуникод без intl (RFC 3492): кириллический домен уходит
 *           в xn---адрес даже без расширения; пинг тоже конвертирует домен;
 *           ошибки HTTP показывают точный адрес запроса — видно, куда летело
 * © 2026 pig-cms.name & Доктор Шрам
 */

session_start();
error_reporting(E_ALL);
ini_set('display_errors', '0');

const GAP_VERSION = 1;
const MAX_BODY    = 65536;  // байт на письмо
const RATE_LIMIT  = 60;     // писем в час с одного IP
const PING_CACHE  = 600;    // кэш пинга, секунд (10 минут)
const GAP_HISTORY = 30;     // сколько последних сообщений выдавать новичку
const GROUP_KEEP  = 200;    // сколько сообщений хранит хост в архиве группы

// v1.11+ (ревью): содержимое .htaccess, закрывающего папку данных от
// прямых ссылок. Двойное правило: Apache 2.4 — Require all denied,
// старый Apache 2.2 — Deny from all. Без него users.json и переписку
// можно было бы скачать напрямую по адресу вида /gap_xxx/users.json
const GAP_HTACCESS = "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Deny from all\n</IfModule>\n";

// ---------- Утилиты ----------

function gap_find_dir(): ?string {
    foreach (glob(__DIR__ . '/gap_*', GLOB_ONLYDIR) ?: [] as $d) {
        if (is_file($d . '/config.json')) return $d;
    }
    return null;
}

function gap_json_read(string $file, $default = []) {
    return is_file($file) ? (json_decode(file_get_contents($file), true) ?? $default) : $default;
}

function gap_json_write(string $file, $data): bool {
    $fp = fopen($file, 'c+');
    if (!$fp) return false;
    flock($fp, LOCK_EX);
    ftruncate($fp, 0); rewind($fp);
    fwrite($fp, json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT));
    fflush($fp); flock($fp, LOCK_UN); fclose($fp);
    return true;
}

// Путь планеты: "/gap" из адреса скрипта
function gap_planet_path(): string {
    return trim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'])), '/');
}

// Пуникод (xn--...) в кириллицу — для показа человеку.
function gap_pretty_host(string $host): string {
    if (function_exists('idn_to_utf8')) {
        $u = idn_to_utf8($host, IDNA_NONTRANSITIONAL_TO_UNICODE, INTL_IDNA_VARIANT_UTS46);
        if ($u) return $u;
    }
    return $host;
}

// Красивый адрес целиком: admin@xn--.../gap → admin@проездом.москва/gap.
function gap_pretty_addr(string $addr): string {
    $at = strpos($addr, '@');
    if ($at === false) return $addr;
    $rest  = substr($addr, $at + 1);
    $slash = strrpos($rest, '/');
    $host  = $slash === false ? $rest : substr($rest, 0, $slash);
    $path  = $slash === false ? '' : substr($rest, $slash);
    return substr($addr, 0, $at) . '@' . gap_pretty_host($host) . $path;
}

// Домен в ASCII (пуникод) — для сравнения планет и транспорта.
// v1.11.3: если расширения intl нет, работает свой кодировщик RFC 3492:
// cURL не умеет кириллические домены и падает с "Could not resolve host"
function gap_ascii_host(string $host): string {
    if (function_exists('idn_to_ascii')) {
        $a = idn_to_ascii($host, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46);
        if ($a) return $a;
    }
    return gap_idn_fallback($host);
}

// Своя конвертация домена в xn-- (RFC 3492). Кодировки кириллицы и
// латиницы покрывает сам алгоритм; ASCII-метки проходят как есть
function gap_idn_fallback(string $host): string {
    $parts = explode('.', $host);
    foreach ($parts as $i => $label) {
        $label = mb_strtolower($label, 'UTF-8'); // домены всегда в нижнем регистре
        if (preg_match('/[^a-z0-9\-_]/i', $label)) {
            $parts[$i] = 'xn--' . gap_puny_encode($label);
        }
    }
    return implode('.', $parts);
}

function gap_puny_digit(int $d): string {
    return $d < 26 ? chr(97 + $d) : chr(22 + $d); // a..z, затем 0..9
}

function gap_puny_adapt(int $delta, int $numpoints, bool $first): int {
    $delta = $first ? intdiv($delta, 700) : intdiv($delta, 2);
    $delta += intdiv($delta, $numpoints);
    $k = 0;
    while ($delta > 455) { $delta = intdiv($delta, 35); $k += 36; }
    return $k + intdiv(36 * $delta, $delta + 38);
}

function gap_puny_encode(string $label): string {
    if (!preg_match_all('/./us', $label, $m)) return $label;
    $cps = [];
    foreach ($m[0] as $ch) $cps[] = mb_ord($ch, 'UTF-8');
    $out = ''; $b = 0;
    foreach ($cps as $cp) if ($cp < 128) { $out .= chr($cp); $b++; }
    $h = $b; if ($b > 0) $out .= '-';
    $n = 128; $delta = 0; $bias = 72; $total = count($cps);
    while ($h < $total) {
        $mn = PHP_INT_MAX;
        foreach ($cps as $cp) if ($cp >= $n && $cp < $mn) $mn = $cp;
        $delta += ($mn - $n) * ($h + 1);
        $n = $mn;
        foreach ($cps as $cp) {
            if ($cp < $n) $delta++;
            if ($cp === $n) {
                $q = $delta;
                for ($k = 36; ; $k += 36) {
                    $t = ($k <= $bias) ? 1 : (($k >= $bias + 26) ? 26 : $k - $bias);
                    if ($q < $t) break;
                    $out .= gap_puny_digit($t + intdiv($q - $t, 36 - $t));
                    $q = intdiv($q - $t, 36 - $t);
                }
                $out .= gap_puny_digit($q);
                $bias = gap_puny_adapt($delta, $h + 1, $h === $b);
                $delta = 0; $h++;
            }
        }
        $delta++;
        $bias = gap_puny_adapt($delta, $h + 1, $h === $b);
        $n++;
    }
    return $out;
}

// Адрес планеты в КРАСИВОМ виде: "проездом.москва/gap".
function gap_planet(): string {
    $p = gap_planet_path();
    return gap_pretty_host($_SERVER['HTTP_HOST'] ?? '') . ($p !== '' ? '/' . $p : '');
}

// Разбор адреса "ящик@домен/путь"
function gap_parse_addr(string $addr): ?array {
    $addr = trim($addr);
    $at = strpos($addr, '@');
    if ($at === false || $at === 0) return null;
    $local = mb_strtolower(substr($addr, 0, $at));
    $rest  = substr($addr, $at + 1);
    $slash = strrpos($rest, '/');
    $host  = $slash === false ? $rest : substr($rest, 0, $slash);
    $path  = $slash === false ? '' : trim(substr($rest, $slash + 1), '/');
    if ($local === '' || $host === '') return null;
    return ['local' => $local, 'host' => $host, 'path' => $path];
}

// Путь файла группы (защита gid регуляркой делается до вызова)
function gap_group_path(string $DIR, string $gid): string {
    return "$DIR/groups/" . preg_replace('/[^a-z0-9-]/', '', $gid) . '.json';
}

// ---------- Инициализация ----------

$DIR = gap_find_dir();

$gap_fanout = [];   // очередь раздачи копий: доедет после ответа браузеру

// v1.11+ (ревью): папки, созданные прошлыми версиями, могли остаться без
// .htaccess — закрываем их на первом же запросе (это одна проверка
// is_file, не запись при каждом обращении)
if ($DIR !== null && !is_file("$DIR/.htaccess")) {
    file_put_contents("$DIR/.htaccess", GAP_HTACCESS);
}

if ($DIR === null) {
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_POST['admin_pass'])) {
        if (mb_strlen($_POST['admin_pass']) < 8) $setup_msg = 'Пароль не короче 8 символов';
        else {
            $name = 'gap_' . bin2hex(random_bytes(3));
            mkdir(__DIR__ . "/$name/mailbox/admin", 0755, true);
            mkdir(__DIR__ . "/$name/rate", 0755, true);
            mkdir(__DIR__ . "/$name/groups", 0755, true);
            file_put_contents(__DIR__ . "/$name/.htaccess", GAP_HTACCESS);
            gap_json_write(__DIR__ . "/$name/config.json",
                ['planet' => gap_planet(), 'created' => time()]);
            gap_json_write(__DIR__ . "/$name/users.json",
                ['admin' => password_hash($_POST['admin_pass'], PASSWORD_DEFAULT)]);
            gap_json_write(__DIR__ . "/$name/blacklist.json", []);
            gap_json_write(__DIR__ . "/$name/ids.json", []);
            header('Location: ' . $_SERVER['PHP_SELF']); exit;
        }
    }
    gap_setup_page($setup_msg ?? ''); exit;
}

// ---------- Вход / выход ----------
// ВАЖНО: logout обрабатывается ДО транспортного перехватчика (?action=...),
// иначе transport отдаёт {"error":"unknown action"} и выход не срабатывает

if (isset($_GET['action']) && $_GET['action'] === 'logout') {
    unset($_SESSION['gap_user']);
    session_destroy();
    header('Location: ' . $_SERVER['PHP_SELF']); exit;
}

// ---------- Транспорт ----------

if (isset($_GET['action'])) {
    header('Content-Type: application/json; charset=utf-8');

    // Пинг: чужая планета спрашивает "ты живая?"
    if ($_GET['action'] === 'ping' && $_SERVER['REQUEST_METHOD'] === 'GET') {
        echo json_encode(['planet' => gap_planet(), 'gap' => GAP_VERSION]);
        exit;
    }

    // Общественная доска: чужая планета спрашивает "кто у тебя на связи?"
    // Отдаём ТОЛЬКО то, что владелец сам опубликовал. Личные контакты не светятся
    if ($_GET['action'] === 'directory' && $_SERVER['REQUEST_METHOD'] === 'GET') {
        $p = gap_json_read("$DIR/public.json", []);
        $people = [];
        foreach ($p as $addr => $info) {
            $people[] = ['addr' => $addr,
                         'name' => (string)($info['name'] ?? ''),
                         'ts' => (int)($info['ts'] ?? 0)];
        }
        echo json_encode(['planet' => gap_planet(), 'people' => $people]);
        exit;
    }

    // Приём конверта
    if ($_GET['action'] === 'receive' && $_SERVER['REQUEST_METHOD'] === 'POST') {
        gap_receive(); exit;
    }
    echo json_encode(['error' => 'unknown action']); exit;
}

// ---------- Посадочная страница приглашения (до входа!) ----------

// Ссылку-приглашение могут открыть и не гаповцы: показываем приветствие
// и объясняем, что вступить можно со СВОЕЙ планеты через вкладку «Чаты».
if (($_GET['tab'] ?? '') === 'join' && empty($_SESSION['gap_user'])) {
    gap_invite_landing($DIR); exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'], $_POST['pass'])) {
    $users = gap_json_read("$DIR/users.json");
    $login = mb_strtolower(trim($_POST['login']));
    if (isset($users[$login]) && password_verify($_POST['pass'], $users[$login])) {
        $_SESSION['gap_user'] = $login;
        header('Location: ' . $_SERVER['PHP_SELF']); exit;
    }
    $err = 'Не подходит. Логин или пароль неверны';
}

if (empty($_SESSION['gap_user'])) { gap_login_page($err ?? ''); exit; }

$who = $_SESSION['gap_user'];
// v1.11.6: пересматриваем сессию при каждом входе — ящик мог быть
// удалён админом или стёрт переустановкой. Призрак из старой сессии
// (не существующий в users.json) выпускается на вход, а не работает
$gap_users = gap_json_read("$DIR/users.json", []);
if (!isset($gap_users[$who])) {
    unset($_SESSION['gap_user']);
    gap_login_page('Сессия устарела: такого ящика на планете больше нет. Войдите заново.');
    exit;
}
unset($gap_users);

// ---------- Отправка из формы ----------

$sent = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['to'], $_POST['body'])) {
    $att = [];
    foreach (preg_split('/\s+/', trim($_POST['att'] ?? '')) as $u) {
        if ($u && preg_match('#^https?://#i', $u)) $att[] = $u;
    }
    $env = [
        'v'       => GAP_VERSION,
        'type'    => 'personal',
        'id'      => 'pmt-' . bin2hex(random_bytes(5)),
        'ts'      => time(),
        'from'    => $who . '@' . gap_planet(),
        'to'      => trim($_POST['to']),
        'subject' => mb_substr(trim($_POST['subject'] ?? ''), 0, 200),
        'body'    => (string)$_POST['body'],
    ];
    if ($att) $env['att'] = $att;
    if (!empty($_POST['reply_to'])) $env['reply_to'] = (string)$_POST['reply_to'];

    if (strlen($env['body']) > MAX_BODY) {
        $sent = ['ok' => false, 'msg' => 'Письмо длиннее лимита 64 КБ'];
    } else {
        $sent = gap_send($env, !empty($_POST['force']));
    }
}

gap_main_page($who, $DIR, $sent);

// Конец ответа: браузер страницу получил — доедаем очередь раздачи копий
if (!empty($gap_fanout)) {
    if (function_exists('fastcgi_finish_request')) fastcgi_finish_request();
    foreach ($gap_fanout as $in) {
        $g = gap_json_read(gap_group_path($DIR, (string)($in['gid'] ?? '')));
        if (!$g) continue;
        foreach (array_keys($g['members']) as $addr) {
            $copy = $in;
            $copy['to'] = $addr;
            gap_send($copy, true);
        }
    }
}

// ============================================================
//                 ТРАНСПОРТ И ДОСТАВКА
// ============================================================

// Локальная доставка конверта в ящик этой планеты
function gap_deliver_local(array $env): bool {
    global $DIR;
    $a = gap_parse_addr($env['to'] ?? '');
    $users = gap_json_read("$DIR/users.json");
    $box = ($a && isset($users[$a['local']])) ? $a['local'] : 'admin';
    $dir = "$DIR/mailbox/$box";
    if (!is_dir($dir) && !mkdir($dir, 0755, true)) return false;
    return (bool)file_put_contents("$dir/{$env['id']}.json",
        json_encode($env, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT), LOCK_EX);
}

// v1.11: превратить конверт gdeny в письмо «дверь закрыта» и снять флажок
// ожидания в книге чатов получателя. Вызывается и из транспорта (чужая
// планета прислала отказ), и из локальной доставки (отказ соседу по дому)
function gap_gdeny_local(array &$in): bool {
    global $DIR;
    $a  = gap_parse_addr($in['to'] ?? '');
    $fa = gap_parse_addr($in['from'] ?? '');
    if (!$a || !$fa) return false;
    $users = gap_json_read("$DIR/users.json");
    $box   = isset($users[$a['local']]) ? $a['local'] : 'admin';
    $parts = explode("\n", (string)($in['body'] ?? ''), 2);
    $gid   = preg_replace('/[^a-z0-9-]/', '', trim((string)$parts[0]));
    $gname = trim((string)($parts[1] ?? ''));
    if ($gid === '') return false;
    $gmapf = "$DIR/mailbox/$box/groups.json";
    $gmap  = gap_json_read($gmapf, []);
    if (!isset($gmap[$gid])) return false;
    // v1.11+ (ревью): отказ признаётся только от планеты-хоста, записанной
    // в книге чатов получателя. Чужой конверт с этим gid молча выбрасываем:
    // посторонний не может закрыть чужую группу поддельным отказом.
    // Сверяем в ASCII (пуникоде): ссылка могла быть вставлена и в xn-- виде
    $p   = trim((string)($gmap[$gid]['host'] ?? ''));
    $sl  = strrpos($p, '/');
    $hst = $sl === false ? $p : substr($p, 0, $sl);
    $pth = $sl === false ? '' : substr($p, $sl + 1);
    $trusted = strcasecmp(gap_ascii_host($fa['host']), gap_ascii_host($hst)) === 0
            && strcasecmp($fa['path'], $pth) === 0;
    if (!$trusted) return false;
    unset($gmap[$gid]['wait']);
    $gmap[$gid]['closed'] = 1;
    gap_json_write($gmapf, $gmap);
    $in['type']    = 'personal';
    $in['subject'] = 'Дверь группы «' . ($gname !== '' ? $gname : $gid) . '» закрыта';
    $in['body']    = 'Заявку в группу «' . ($gname !== '' ? $gname : $gid)
                   . '» пока не одобрили — дверь закрыта.' . "\n"
                   . 'Это не молчание: заявку рассмотрели, но пока не пустили.' . "\n"
                   . 'Чат можно забыть кнопкой «✖», а позже попросить у владельца'
                   . ' свежую ссылку и подать заявку снова.';
    return true;
}

// ============================================================
//            КНИГА КОНТАКТОВ И ПИНГ
// ============================================================

function gap_contact_save(string $DIR, string $addr): void {
    $c = gap_json_read("$DIR/contacts.json", []);
    $c[trim($addr)] = time();
    gap_json_write("$DIR/contacts.json", $c);
}

// Общественный контакт: владелец планеты публикует адрес добровольно
function gap_public_save(string $DIR, string $addr, string $name = ''): void {
    $c = gap_json_read("$DIR/public.json", []);
    $c[trim($addr)] = ['ts' => time(), 'name' => mb_substr($name, 0, 60)];
    gap_json_write("$DIR/public.json", $c);
}

// ПИНГ чужой планеты перед вылетом. Кэш на 10 минут.
// v1.11.1: возвращает [жива?, причина] — причина попадает на экран,
// чтобы «не отзывается на пинг» перестало быть телепатической задачей

function gap_ping(string $DIR, string $host, string $path): array {
    $host = gap_ascii_host($host);   // v1.11.3: cURL не умеет кириллические домены
    $key   = strtolower($host) . '/' . $path;
    $cache = gap_json_read("$DIR/ping.json", []);
    if (($cache[$key]['ok'] ?? 0) > time() - PING_CACHE) return ['ok' => true, 'err' => ''];

    $url = 'https://' . $host . ($path !== '' ? '/' . $path : '') . '/pigmail.php?action=ping';
    $resp = false; $code = 0; $err = '';
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_USERAGENT    => 'GAP2P/1.11.6',
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_TIMEOUT        => 3,
        ]);
        $resp = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($resp === false) $err = curl_error($ch);
        curl_close($ch);
    } else {
        $ctx = stream_context_create(['http' => ['method' => 'GET', 'header' => "User-Agent: GAP2P/1.11.6\r\n", 'timeout' => 3, 'ignore_errors' => true]]);
        $resp = @file_get_contents($url, false, $ctx);
        $code = $resp === false ? 0 : 200;
    }

    if ($resp !== false && $code === 200) {
        $j = json_decode((string)$resp, true);
        if (is_array($j) && isset($j['planet'], $j['gap'])) {
            $cache[$key]['ok'] = time();
            gap_json_write("$DIR/ping.json", $cache);
            return ['ok' => true, 'err' => ''];
        }
        $err = 'планета ответила, но не конвертом';
    } elseif ($code !== 0) {
        $err = "HTTP $code";
    }
    return ['ok' => false, 'err' => trim($err)];
}

// Отправка конверта на чужую планету (или запись на свою — без HTTP)
function gap_send(array $env, bool $force = false): array {
    global $DIR;

    // 1. Разбираем адрес "ящик@домен/путь"
    $a = gap_parse_addr($env['to']);
    if (!$a) return ['ok' => false, 'msg' => 'Не понял адрес получателя'];

    // 2. Свой/чужой сравниваем в ASCII (пуникоде)
    // v1.11.4: только через gap_ascii_host() — раньше здесь дублировался
    // idn_to_ascii, и без ext-intl свой кириллический домен не совпадал
    // с адресом в пуникоде: письмо себе уходило по сети
    $me   = gap_ascii_host($_SERVER['HTTP_HOST'] ?? '');
    $them = gap_ascii_host($a['host']);

    // Своя планета? Кладём письмо файлом
    if (strcasecmp($them, $me) === 0
        && strcasecmp($a['path'], gap_planet_path()) === 0) {
        if (($env['type'] ?? '') === 'gdeny' && !gap_gdeny_local($env)) {
            // v1.11+ (ревью): отказ не от планеты-хоста — молча мимо
            return ['ok' => true, 'msg' => 'Конверт не принят'];
        }
        $ok = gap_deliver_local($env);
        return ['ok' => $ok, 'msg' => $ok ? 'Доставлено локально' : 'Не удалось записать письмо'];
    }

    // 3. КИРИЛЛИЦУ ДОМЕНА — В PUNYCODE (свой fallback, если intl нет)
    $a['host'] = gap_ascii_host($a['host']);

    // ПИНГ ПЕРЕД ВЫЛЕТОМ
    $ping = gap_ping($DIR, $a['host'], $a['path']);
    if (!$force && !$ping['ok']) {
        return ['ok' => false, 'confirm' => true,
                'msg' => 'Планета ' . gap_pretty_host($a['host']) . ' не отзывается на пинг'
                       . ($ping['err'] !== '' ? ' (' . $ping['err'] . ')' : '')
                       . '. Отправить всё равно? (запрос: https://' . $a['host']
                       . ($a['path'] !== '' ? '/' . $a['path'] : '') . '/pigmail.php?action=ping)'];
    }

    // 4. Адрес чужого сервера и тело запроса
    $url  = 'https://' . $a['host'] . ($a['path'] !== '' ? '/' . $a['path'] : '') . '/pigmail.php?action=receive';
    $data = json_encode($env, JSON_UNESCAPED_UNICODE);
    $resp = false; $code = 0; $curl_err = '';

    // 5a. cURL
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $data,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_USERAGENT    => 'GAP2P/1.11.6',
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_TIMEOUT        => 8,
        ]);
        $resp = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if ($resp === false) $curl_err = curl_error($ch);
        curl_close($ch);

    // 5b. Без cURL
    } else {
        $ctx = stream_context_create(['http' => [
            'method'  => 'POST',
            'header'  => "User-Agent: GAP2P/1.11.6\r\nContent-Type: application/json\r\n",
            'content' => $data,
            'timeout' => 8,
            'ignore_errors' => true,
        ]]);
        $resp = @file_get_contents($url, false, $ctx);
        $code = $resp === false ? 0 : 200;
    }

    // 6. Читаем ответ
    if ($resp !== false) {
        $j = json_decode((string)$resp, true);
        if (($j['ok'] ?? false) === true) {
            // В книгу контактов идут только личные письма, не служебные
            if (($env['type'] ?? 'personal') === 'personal') gap_contact_save($DIR, $env['to']);
            return ['ok' => true, 'msg' => 'Письмо ушло на ' . gap_pretty_host($a['host'])];
        }
        if ($code === 400) return ['ok' => false, 'msg' => "Чужая планета не приняла конверт (версия?) — запрос: $url"];
        if ($code === 429) return ['ok' => false, 'msg' => "Планета считает нас спамером, попробуй позже — запрос: $url"];
        if ($code === 403) return ['ok' => false, 'msg' => "В группу не пустили: заявка не одобрена (или вас исключили) — запрос: $url"];
        return ['ok' => false, 'msg' => "Планета ответила кодом $code — запрос: $url"];
    }

    // 7. Связи не было
    return ['ok' => false, 'msg' => 'Планета не отвечает: ' . $url . ($curl_err ? ' — ' . $curl_err : '')];
}

// Приём конверта (?action=receive)
function gap_receive(): void {
    global $DIR;

    $ip    = $_SERVER['REMOTE_ADDR'] ?? '0';
    $rates = gap_json_read("$DIR/rate/ip.json", []);
    $hour  = floor(time() / 3600);
    if (($rates[$ip][$hour] ?? 0) >= RATE_LIMIT) { http_response_code(429); exit; }

    $in = json_decode(file_get_contents('php://input'), true) ?? [];
    $id = (string)($in['id'] ?? '');
    $to = (string)($in['to'] ?? '');
    $body = (string)($in['body'] ?? '');

    if ((int)($in['v'] ?? 0) !== GAP_VERSION || $id === '' || $to === ''
        || strlen($body) > MAX_BODY || !preg_match('/^[\w-]{4,40}$/', $id)) {
        http_response_code(400); exit;
    }

    // Конверты на служебный ящик "groups" обрабатывает хозяин группы
    $a0 = gap_parse_addr($to);
    if ($a0 && $a0['local'] === 'groups') {
        gap_group_incoming($in); exit;
    }

    // v1.11: конверт gdeny — «дверь закрыта». Превращаем его в обычное
    // письмо и снимаем флажок ожидания в книге чатов получателя
    if (($in['type'] ?? '') === 'gdeny' && !gap_gdeny_local($in)) {
        echo json_encode(['ok' => true]); exit; // отказ не от хоста — молча мимо
    }

    // Дубликат считаем ВНУТРИ одного ящика: одно письмо группы с одним
    // номером законно уезжает нескольким ящикам этой же планеты.
    $users = gap_json_read("$DIR/users.json");
    $box   = ($a0 && isset($users[$a0['local']])) ? $a0['local'] : 'admin';
    $ids   = gap_json_read("$DIR/ids.json");
    $key   = $box . '/' . $id;
    if (isset($ids[$key])) { echo json_encode(['ok' => true]); exit; } // дубликат — молча

    if (!gap_deliver_local($in)) { http_response_code(500); exit; }
    $ids[$key] = 1;
    gap_json_write("$DIR/ids.json", $ids);
    $rates[$ip][$hour] = ($rates[$ip][$hour] ?? 0) + 1;
    gap_json_write("$DIR/rate/ip.json", $rates);

    echo json_encode(['ok' => true]);
}

// ============================================================
//                 ГРУППЫ (вариант Б — хост)
// ============================================================
// Группа живёт на планете создателя: список участников, дверь,
// предисловие и архив — у хоста. Письма группы хост раздаёт всем
// участникам, у каждого они лежат в своём ящике и склеиваются в ленту.

// Обработка служебных конвертов на ящике groups (только на планете-хосте)
function gap_group_incoming(array $in): void {
    global $DIR;
    $type = (string)($in['type'] ?? '');
    $from = (string)($in['from'] ?? '');
    if (!gap_parse_addr($from)) { http_response_code(400); exit; }
    if (!preg_match('/^[\w-]{4,40}$/', (string)($in['id'] ?? ''))) { http_response_code(400); exit; }

    if ($type === 'gjoin' || $type === 'gleave') {
        $gid = trim((string)$in['body']);
        if (!preg_match('/^g-[a-f0-9]{8}$/', $gid)) { http_response_code(400); exit; }
        $g = gap_json_read(gap_group_path($DIR, $gid));

        if (!$g) {
            // Группы нет — вежливая отписка просителю
            gap_deliver_local([
                'v' => GAP_VERSION, 'type' => 'personal',
                'id' => 'pmt-' . bin2hex(random_bytes(5)), 'ts' => time(),
                'from' => 'groups@' . gap_planet(), 'to' => $from,
                'subject' => 'Группа не найдена',
                'body' => 'Группы ' . $gid . ' на планете ' . gap_planet() . ' нет.',
            ]);
            echo json_encode(['ok' => true]); exit;
        }

        if ($type === 'gjoin') {
            if (($g['door'] ?? 'open') === 'open') {
                if (!isset($g['members'][$from])) $g['members'][$from] = time();
                gap_json_write(gap_group_path($DIR, $gid), $g);
                gap_group_welcome($DIR, $g, $from);
            } else {
                // Дверь с одобрением: заявка в очередь, письмо владельцу
                if (!isset($g['members'][$from]) && !isset($g['pending'][$from])) {
                    $g['pending'][$from] = time();
                    gap_json_write(gap_group_path($DIR, $gid), $g);
                    $oa = gap_parse_addr($g['owner']);
                    if ($oa) gap_deliver_local([
                        'v' => GAP_VERSION, 'type' => 'personal',
                        'id' => 'pmt-' . bin2hex(random_bytes(5)), 'ts' => time(),
                        'from' => $from, 'to' => $g['owner'],
                        'subject' => 'Заявка в группу «' . $g['name'] . '»',
                        'body' => gap_pretty_addr($from) . ' просит принять в группу «' . $g['name'] . '».'
                                . "\nОткрой вкладку «Чаты», выбери группу и нажми «Принять» или «Отказать».",
                    ]);
                }
            }
        } else { // gleave — выход по собственному желанию, хост обязан исполнить
            $was = isset($g['members'][$from]);
            unset($g['members'][$from], $g['pending'][$from]);
            gap_json_write(gap_group_path($DIR, $gid), $g);
            if ($was) {
                gap_deliver_local([
                    'v' => GAP_VERSION, 'type' => 'personal',
                    'id' => 'pmt-' . bin2hex(random_bytes(5)), 'ts' => time(),
                    'from' => 'groups@' . gap_planet(), 'to' => $from,
                    'subject' => 'Вы вышли из группы «' . $g['name'] . '»',
                    'body' => 'Твой адрес убран из списка участников группы «' . $g['name'] . '» на планете ' . gap_planet() . '.',
                ]);
            }
        }
        echo json_encode(['ok' => true]); exit;
    }

    if ($type === 'group') {
        gap_group_deliver($in, true);
        exit;
    }

    http_response_code(400); exit;
}

// Записать сообщение в архив группы, ответить отправителю и раздать копии.
// respond=true  — вызов из транспорта: ответ конвертом, раздача после него;
// respond=false — вызов со страницы самого хоста: копии копим в очередь,
//                 чтобы страница хоста не ждала чужие планеты.
// До v1.7 реплика хоста со своей планеты падала в его ящик мимо архива
// и раздачи — участники её не видели, и в истории новичка её не было.
function gap_group_deliver(array $in, bool $respond = true): array {
    global $DIR, $gap_fanout;
    $gid = (string)($in['gid'] ?? '');
    if (!preg_match('/^g-[a-f0-9]{8}$/', $gid)) {
        if ($respond) http_response_code(400);
        return ['ok' => false, 'msg' => 'Кривой идентификатор группы'];
    }
    $g = gap_json_read(gap_group_path($DIR, $gid));
    $from = (string)($in['from'] ?? '');
    // Писать в группу может только участник списка. Остальным — честный отказ
    if (!$g || !isset($g['members'][$from])) {
        if ($respond) { http_response_code(403); echo json_encode(['ok' => false]); }
        return ['ok' => false, 'msg' => 'В группу не пустили: заявка не одобрена (или вас исключили)'];
    }

    // Архив — сразу и до любой раздачи
    $g['msgs'][] = ['id'   => (string)$in['id'],
                    'ts'   => (int)($in['ts'] ?? time()),
                    'from' => $from,
                    'body' => (string)($in['body'] ?? '')];
    if (count($g['msgs']) > GROUP_KEEP) $g['msgs'] = array_slice($g['msgs'], -GROUP_KEEP);
    gap_json_write(gap_group_path($DIR, $gid), $g);

    // Ответ отправителю — до раздачи, чтобы он не ждал чужие планеты
    if ($respond) {
        echo json_encode(['ok' => true]);
        if (function_exists('fastcgi_finish_request')) fastcgi_finish_request();
    }

    // Копии участникам (включая автора — его ящик тоже):
    // из транспорта — сразу, со страницы хоста — в очередь на конец ответа
    foreach (array_keys($g['members']) as $addr) {
        $copy = $in;
        $copy['to'] = $addr;
        if ($respond) gap_send($copy, true);   // без повторного пинга на каждого
        else $gap_fanout[] = $copy;
    }
    return ['ok' => true, 'msg' => 'Сообщение в группе'];
}

// Приветствие новичку: предисловие группы + последние GAP_HISTORY сообщений
function gap_group_welcome(string $DIR, array $g, string $addr): void {
    $hist = '';
    foreach (array_slice($g['msgs'] ?? [], -GAP_HISTORY) as $m) {
        $hist .= date('d.m H:i', (int)$m['ts']) . ' · ' . gap_pretty_addr($m['from']) . ': '
               . str_replace("\n", ' ', $m['body']) . "\n";
    }
    if ($hist === '') $hist = '(в группе пока тихо — это первое сообщение, которое ты прочёл)';
    $env = [
        'v' => GAP_VERSION, 'type' => 'group',
        'id' => 'pmt-' . bin2hex(random_bytes(5)), 'ts' => time(),
        'gid' => $g['gid'], 'gname' => $g['name'],
        'from' => $g['owner'], 'to' => $addr,
        'subject' => 'Добро пожаловать в «' . $g['name'] . '»',
        'body' => ($g['preface'] !== '' ? "Предисловие группы:\n" . $g['preface'] . "\n\n" : '')
                . "Последние сообщения (до " . GAP_HISTORY . "):\n" . $hist,
    ];
    gap_send($env, true);
}

// ============================================================
//                    СТРАНИЦЫ
// ============================================================

function gap_page_head(string $title): void { ?>
<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title><?= htmlspecialchars($title) ?></title>
<style>
 body{font-family:sans-serif;background:#0d1117;color:#e6edf3;margin:0}
 .wrap{max-width:720px;margin:40px auto;padding:0 16px}
/* Свои стили — только для полей ввода и кнопок с классом btn,
   чтобы не ломать кнопки и селект виджета радио */
 input,textarea{display:block;width:100%;margin:8px 0;padding:10px;
   box-sizing:border-box;background:#161b22;border:1px solid #30363d;color:#e6edf3;border-radius:6px}
 .btn{background:#238636;border:0;color:#fff;cursor:pointer;padding:10px}
 a{color:#58a6ff}
 .err{color:#ff7b72}.ok{color:#4ae58a}.mut{color:#9aa4b2}
 .chip{display:inline-block;margin:2px 4px 2px 0;padding:4px 10px;
   background:#161b22;border:1px solid #30363d;border-radius:14px;text-decoration:none}
 .msg{border:1px solid #21262d;border-radius:8px;padding:8px 10px;margin:8px 0;background:#10151c}
 .panel{border:1px solid #30363d;border-radius:8px;padding:10px;margin:10px 0}
 table td{border-bottom:1px solid #21262d;vertical-align:top}
 img{max-width:100%;border-radius:6px;margin:6px 0}
 code{overflow-wrap:anywhere;word-break:break-all}
</style></head><body><div class="wrap">
<?php }

function gap_setup_page(string $msg): void {
    gap_page_head('GAP2P — установка планеты');
    echo '<h2>🐷 Первая установка GAP2P</h2>
    <p>На планете ещё нет почты. Придумайте пароль администратора —
       он же будет паролем ящика admin.</p>
    <details><summary>Сервер на Nginx без Apache? Проверьте защиту папки данных</summary>
    <p>Файл .htaccess, закрывающий папку данных от прямых ссылок,
       работает только на Apache. Если сервер на чистом Nginx (например,
       VPS), добавьте в конфиг сервера:</p>
    <pre>location ~ ^/gap_ {
    deny all;
}</pre>
    <p>Без этого файлы users.json и переписку можно скачать напрямую.</p>
    </details>
    <form method="POST">';
    if ($msg) echo "<p class='err'>$msg</p>";
    echo '<input type="password" name="admin_pass" placeholder="Пароль админа (не короче 8)">
          <button class="btn">Создать планету</button></form></div></body></html>';
}

function gap_login_page(string $err): void {
    gap_page_head('GAP2P — вход');
    echo '<h2>Вход на планету ' . htmlspecialchars(gap_planet()) . '</h2>
    <form method="POST">';
    if ($err) echo "<p class='err'>$err</p>";
    echo '<input name="login" placeholder="Ящик или admin" autocomplete="off">
          <input type="password" name="pass" placeholder="Пароль">
          <button class="btn">Войти</button></form></div></body></html>';
}

// Посадочная страница приглашения — для тех, кто открыл ссылку не со своей планеты
function gap_invite_landing(string $DIR): void {
    $gid = preg_replace('/[^a-z0-9-]/', '', $_GET['g'] ?? '');
    $g = $gid ? gap_json_read(gap_group_path($DIR, $gid)) : null;
    gap_page_head('Приглашение в группу');
    if (!$g) {
        echo '<p class="err">Приглашение недействительно: группа не найдена.</p>';
    } else {
        echo '<h3>Группа «' . htmlspecialchars($g['name']) . '»</h3>';
        if (!empty($g['preface'])) echo '<p>' . nl2br(htmlspecialchars($g['preface'])) . '</p>';
        echo '<p>Это приглашение с планеты <b>' . htmlspecialchars(gap_planet()) . '</b>.</p>'
           . '<p>Чтобы вступить: открой СВОЮ планету GAP, вкладку «Чаты»,'
           . ' вставь эту ссылку в поле «Вступить по ссылке» и нажми «Разобрать».</p>';
    }
    echo '</div></body></html>';
}

function gap_main_page(string $who, string $DIR, ?array $sent): void {
    $tab = $_GET['tab'] ?? 'read';
    if ($tab === 'join') $tab = 'chats';   // у залогиненных ссылка-приглашение ведёт в чаты
    gap_page_head('GAP2P — ' . $who);

    // Радио — виджет ПиГ-КМС
    echo '<div id="pig-galaxy-radio-widget" data-theme="glass-light" data-layout="slim-90"></div>';

    echo '<p>Ящик: <b>' . htmlspecialchars($who) . '@' . htmlspecialchars(gap_planet()) . '</b>
          · <a href="?tab=read">Прочитать</a> · <a href="?tab=write">Написать</a>
          · <a href="?tab=chats">Чаты</a> · <a href="?tab=contacts">Контакты</a>'
          . ($who === 'admin' ? ' · <a href="?tab=users">Пользователи</a>' : '')
          . ' · <a href="?action=logout">Выйти</a></p><hr>';
    if ($tab === 'write') gap_tab_write($sent);
    elseif ($tab === 'contacts') gap_tab_contacts($DIR);
    elseif ($tab === 'chats') gap_tab_chats($who, $DIR);
    elseif ($tab === 'users' && $who === 'admin') gap_tab_users($who, $DIR);
    else gap_tab_read($who, $DIR);

    echo '<hr><p style="text-align:center;font-size:13px;color:#8b949e">
    GAP2P «Старт» · © 2026 pig-cms.name & Доктор Шрам</p>
    <script src="https://pig-cms.name/widget/galaxy_radio.js" defer></script>
    </div></body></html>';
}

// Экран подтверждения заявки (после разбора ссылки).
// v1.11.1: если пинг не прошёл — повторный показ формы с галочкой
// «всё равно отправить», иначе вопрос висит без ответа
function gap_join_confirm_form(string $gid, string $host, string $name, bool $force = false): void {
    echo '<div class="panel">'
       . '<p>Группа: <b>' . htmlspecialchars($name !== '' ? $name : $gid) . '</b><br>'
       . 'Хост: ' . htmlspecialchars(gap_pretty_addr('группа@' . $host)) . '</p>'
       . '<form method="POST">'
       . '<input type="hidden" name="do_join" value="1">'
       . '<input type="hidden" name="g" value="' . htmlspecialchars($gid) . '">'
       . '<input type="hidden" name="host" value="' . htmlspecialchars($host) . '">'
       . '<input type="hidden" name="name" value="' . htmlspecialchars($name) . '">';
    if ($force) {
        echo '<label style="display:block;margin:4px 0;font-size:14px">'
           . '<input type="checkbox" name="force" value="1" style="display:inline-block;width:auto;margin:0 6px 0 0">'
           . 'Всё равно отправить — может, планета просто спит</label>';
    }
    echo '<button class="btn">Отправить заявку на вступление</button></form></div>';
}

function gap_tab_read(string $who, string $DIR): void {
    // Удалить у себя
    if (isset($_GET['del'])) {
        $id = $_GET['del'];
        if (preg_match('/^[\w-]+$/', $id) && is_file("$DIR/mailbox/$who/$id.json"))
            unlink("$DIR/mailbox/$who/$id.json");
        header('Location: ?tab=read'); exit;
    }

    // Прочитать письмо
    if (isset($_GET['id'])) {
        $id = $_GET['id'];
        $file = "$DIR/mailbox/$who/$id.json";
        if (!preg_match('/^[\w-]+$/', $id) || !is_file($file)) {
            echo '<p class="err">Письмо не найдено</p>'; return;
        }
        $e = gap_json_read($file);
              if (!$e) { echo '<p class="err">Письмо повреждено (скорее всего, оборвалась запись). Удали его.</p>'; return; }
      
        if (($e['type'] ?? 'personal') === 'group') {
            echo '<p class="mut">Это письмо группы — смотри вкладку «Чаты».</p>'; return;
        }
        echo '<p><a href="?tab=read">← ко всем письмам</a>
              · <a href="?tab=read&del=' . urlencode($id) . '">🗑 удалить у себя</a></p>';
        echo '<p>От: <b>' . htmlspecialchars(gap_pretty_addr($e['from'] ?? '?')) . '</b><br>'
           . 'Кому: ' . htmlspecialchars(gap_pretty_addr($e['to'] ?? '')) . '<br>'
           . 'Когда: ' . date('d.m.Y H:i', (int)($e['ts'] ?? 0)) . '</p>';
        echo '<h3>' . htmlspecialchars($e['subject'] ?: '(без темы)') . '</h3>';
        echo '<p>' . nl2br(htmlspecialchars($e['body'] ?? '')) . '</p>';
        foreach ($e['att'] ?? [] as $u) {
            $u = htmlspecialchars($u, ENT_QUOTES);
            if (preg_match('/\.(jpe?g|png|gif|webp|avif)$/i', $u))
                echo "<img src=\"$u\" loading=\"lazy\">";
            elseif (preg_match('/\.(mp3|ogg|wav|m4a)$/i', $u))
                echo "<audio controls src=\"$u\" style=\"width:100%\"></audio>";
            else
                echo "<p><a href=\"$u\" target=\"_blank\" rel=\"noopener\">📎 $u</a></p>";
        }
        if (!empty($e['reply_to'])) echo '<p class="mut">Это ответ на письмо ' . htmlspecialchars($e['reply_to']) . '</p>';
        echo '<p><a href="?tab=write&to=' . urlencode($e['from'] ?? '')
           . '&subject=' . urlencode('Re: ' . ($e['subject'] ?? ''))
           . '&reply=' . urlencode($id) . '">↩ Ответить</a></p>';
        return;
    }

    // Список писем: только личные, групповые живут во вкладке «Чаты»
    $files = glob("$DIR/mailbox/$who/*.json") ?: [];
    usort($files, function ($a, $b) { return filemtime($b) - filemtime($a); });
    $shown = 0;
    echo '<table width="100%" cellpadding="6">';
    foreach ($files as $f) {
        $e = gap_json_read($f);
        if (($e['type'] ?? 'personal') === 'group') continue;
        $shown++;
        $id = basename($f, '.json');
        echo '<tr><td class="mut" style="white-space:nowrap">' . date('d.m H:i', filemtime($f)) . '</td>'
           . '<td><a href="?tab=read&id=' . urlencode($id) . '"><b>'
           . htmlspecialchars($e['subject'] ?: '(без темы)') . '</b></a><br>'
           . '<span class="mut">' . htmlspecialchars(gap_pretty_addr($e['from'] ?? '?')) . '</span></td></tr>';
    }
    echo '</table>';
    if (!$shown) echo '<p>Ящик пуст. Напиши кому-нибудь — или загляни в «Чаты».</p>';
}

// Вкладка «Контакты»: личная книга и общественная доска планеты.
// Личные видит только владелец; общественные — публичная доска,
// которую чужие планеты читают через ?action=directory
function gap_tab_contacts(string $DIR): void {

    // --- Импорт контактов списком ---
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['do_import'])) {
        $kind = ($_POST['ikind'] ?? '') === 'public' ? 'public' : 'personal';
        $ok = []; $bad = [];
        foreach (preg_split('/[\r\n,;]+/', (string)$_POST['ilist'] ?? '') as $line) {
            $line = trim($line);
            if ($line === '') continue;
            $name = '';
            if (preg_match('/^(.+?)\s*\|\s*(.+)$/u', $line, $m)) {
                $line = trim($m[1]); $name = trim($m[2]);
            }
            $a = gap_parse_addr($line);
            if (!$a) { $bad[] = $line; continue; }
            $addr = $a['local'] . '@' . $a['host'] . ($a['path'] !== '' ? '/' . $a['path'] : '');
            if ($kind === 'public') gap_public_save($DIR, $addr, $name);
            else gap_contact_save($DIR, $addr);
            $ok[] = $addr;
        }
        echo '<p class="ok">📥 Импортировано: ' . count($ok) . '</p>';
        if ($bad) {
            echo '<p class="err">Пропущены строки — не разобрал адрес:</p><ul>';
            foreach (array_slice($bad, 0, 5) as $b) echo '<li class="mut">' . htmlspecialchars($b) . '</li>';
            if (count($bad) > 5) echo '<li class="mut">… и ещё ' . (count($bad) - 5) . '</li>';
            echo '</ul>';
        }
    }
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_POST['addr'])) {
        $a = gap_parse_addr($_POST['addr']);
        if ($a) {
            $addr = $a['local'] . '@' . $a['host'] . ($a['path'] !== '' ? '/' . $a['path'] : '');
            if (($_POST['kind'] ?? '') === 'public') {
                gap_public_save($DIR, $addr, trim($_POST['pname'] ?? ''));
            } else {
                gap_contact_save($DIR, $addr);
            }
            header('Location: ?tab=contacts'); exit;
        }
        echo '<p class="err">Не понял адрес — нужен вид ящик@планета/путь</p>';
    }

    // Перекладываем: личный → общественный и обратно
    if (isset($_GET['pub'])) {
        $c = gap_json_read("$DIR/contacts.json", []);
        if (isset($c[$_GET['pub']])) {
            gap_public_save($DIR, $_GET['pub']);
            unset($c[$_GET['pub']]);
            gap_json_write("$DIR/contacts.json", $c);
        }
        header('Location: ?tab=contacts'); exit;
    }
    if (isset($_GET['priv'])) {
        $p = gap_json_read("$DIR/public.json", []);
        if (isset($p[$_GET['priv']])) {
            unset($p[$_GET['priv']]);
            gap_json_write("$DIR/public.json", $p);
            gap_contact_save($DIR, $_GET['priv']);
        }
        header('Location: ?tab=contacts'); exit;
    }

    // Удаление
    if (isset($_GET['rm'])) {
        if (($_GET['kind'] ?? '') === 'public') {
            $p = gap_json_read("$DIR/public.json", []);
            unset($p[$_GET['rm']]);
            gap_json_write("$DIR/public.json", $p);
        } else {
            $c = gap_json_read("$DIR/contacts.json", []);
            unset($c[$_GET['rm']]);
            gap_json_write("$DIR/contacts.json", $c);
        }
        header('Location: ?tab=contacts'); exit;
    }

    echo '<h3>📖 Контакты</h3>
    <form method="POST">
      <input name="addr" placeholder="ящик@планета/путь" required>
      <label style="font-size:14px"><input type="radio" name="kind" value="personal" checked style="display:inline-block;width:auto;margin:0 6px 0 0">личный</label>
      <label style="font-size:14px;margin-left:12px"><input type="radio" name="kind" value="public" style="display:inline-block;width:auto;margin:0 6px 0 0">общественный</label>
      <input name="pname" placeholder="Как показать имя на доске (для общественных)">
      <button class="btn">Добавить контакт</button>
    </form>

    <h4>📥 Импорт списком</h4>
    <form method="POST">
      <input type="hidden" name="do_import" value="1">
      <textarea name="ilist" rows="6" placeholder="адрес1@планета/путь&#10;адрес2@планета/путь | Имя на доске&#10;(по одному в строке; можно через запятую)"></textarea>
      <label style="font-size:14px"><input type="radio" name="ikind" value="personal" checked style="display:inline-block;width:auto;margin:0 6px 0 0">в личные</label>
      <label style="font-size:14px;margin-left:12px"><input type="radio" name="ikind" value="public" style="display:inline-block;width:auto;margin:0 6px 0 0">на общественную доску</label>
      <button class="btn">Импортировать</button>
    </form><hr>';

    $c = gap_json_read("$DIR/contacts.json", []);
    arsort($c);
    echo '<h4>🔒 Личные — видишь только ты</h4>';
    if (!$c) {
        echo '<p class="mut">Пусто. Адрес попадает сюда сам после удачной отправки письма.</p>';
    } else {
        echo '<table width="100%" cellpadding="6">';
        foreach ($c as $addr => $ts) {
            echo '<tr><td><a href="?tab=write&to=' . urlencode($addr) . '">'
               . htmlspecialchars(gap_pretty_addr($addr)) . '</a></td>'
               . '<td class="mut" style="white-space:nowrap">' . date('d.m.y H:i', (int)$ts)
               . ' · <a href="?tab=contacts&pub=' . urlencode($addr) . '" title="На общественную доску">🌍</a>'
               . ' · <a href="?tab=contacts&rm=' . urlencode($addr) . '">🗑</a></td></tr>';
        }
        echo '</table>';
    }

    $p = gap_json_read("$DIR/public.json", []);
    echo '<h4>🌍 Общественные — публичная доска планеты</h4>';
    if (!$p) {
        echo '<p class="mut">Доска пуста. Опубликованные контакты видит любая планета через action=directory.</p>';
    } else {
        echo '<table width="100%" cellpadding="6">';
        foreach ($p as $addr => $info) {
            echo '<tr><td><a href="?tab=write&to=' . urlencode($addr) . '">'
               . htmlspecialchars($info['name'] !== '' ? $info['name'] : gap_pretty_addr($addr)) . '</a><br>'
               . '<span class="mut">' . htmlspecialchars(gap_pretty_addr($addr)) . '</span></td>'
               . '<td class="mut" style="white-space:nowrap">' . date('d.m.y H:i', (int)($info['ts'] ?? 0))
               . ' · <a href="?tab=contacts&priv=' . urlencode($addr) . '" title="Вернуть в личные">🔒</a>'
               . ' · <a href="?tab=contacts&rm=' . urlencode($addr) . '&kind=public">🗑</a></td></tr>';
        }
        echo '</table>';
    }
}

// Вкладка «Пользователи» — только для admin: завести ящик, глянуть список,
// удалить. Пароль сразу уходит в хэш; admin удалить нельзя — иначе планета
// останется без входа.
function gap_tab_users(string $who, string $DIR): void {
    // Создание ящика
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['new_login'], $_POST['new_pass'])) {
        $login = mb_strtolower(trim($_POST['new_login']));
        $pass  = (string)$_POST['new_pass'];
        $users = gap_json_read("$DIR/users.json", []);
        if ($login === '' || !preg_match('/^[\p{L}\p{N}_-]{2,30}$/u', $login)) {
            $msg = ['ok' => false, 't' => 'Логин: 2–30 букв или цифр, без пробелов и собачек'];
        } elseif (isset($users[$login])) {
            $msg = ['ok' => false, 't' => 'Такой ящик уже есть'];
        } elseif (mb_strlen($pass) < 8) {
            $msg = ['ok' => false, 't' => 'Пароль не короче 8 символов'];
        } else {
            $users[$login] = password_hash($pass, PASSWORD_DEFAULT);
            gap_json_write("$DIR/users.json", $users);
            mkdir("$DIR/mailbox/$login", 0755, true);
            $msg = ['ok' => true, 't' => 'Ящик создан: ' . $login . '@' . gap_planet()];
        }
    }

    // Удаление ящика
    if (isset($_GET['rmu'])) {
        $login = mb_strtolower(trim($_GET['rmu']));
        if ($login !== '' && $login !== 'admin') {
            $users = gap_json_read("$DIR/users.json", []);
            unset($users[$login]);
            gap_json_write("$DIR/users.json", $users);
            if (is_dir("$DIR/mailbox/$login")) {
                foreach (glob("$DIR/mailbox/$login/*") ?: [] as $f) @unlink($f);
                @rmdir("$DIR/mailbox/$login");
            }
        }
        header('Location: ?tab=users'); exit;
    }

    echo '<h3>👥 Пользователи</h3>';
    if (isset($msg)) {
        echo $msg['ok'] ? '<p class="ok">✅ ' . htmlspecialchars($msg['t']) . '</p>'
                        : '<p class="err">❌ ' . htmlspecialchars($msg['t']) . '</p>';
    }

    echo '<form method="POST">
      <input name="new_login" placeholder="Логин нового ящика (можно кириллицей)" required>
      <input type="password" name="new_pass" placeholder="Пароль (не короче 8)" required>
      <button class="btn">Создать ящик</button>
    </form><hr>';

    $users = gap_json_read("$DIR/users.json", []);
    echo '<table width="100%" cellpadding="6">';
    foreach (array_keys($users) as $login) {
        $n = count(glob("$DIR/mailbox/$login/*.json") ?: []);
        echo '<tr><td><b>' . htmlspecialchars($login) . '</b><br>'
           . '<span class="mut">' . htmlspecialchars($login . '@' . gap_planet()) . '</span></td>'
           . '<td class="mut" style="white-space:nowrap">' . $n . ' писем · '
           . ($login === 'admin'
              ? '<span class="mut" title="Главный ящик планеты — не удаляется">🔒 главный</span>'
              : '<a href="?tab=users&rmu=' . urlencode($login) . '" title="Удалить ящик вместе с письмами">🗑</a>')
           . '</td></tr>';
    }
    echo '</table>';
}


function gap_tab_chats(string $who, string $DIR): void {
    $me   = $who . '@' . gap_planet();
    $gmap = gap_json_read("$DIR/mailbox/$who/groups.json", []);

    // --- Разбор вставленной ссылки-приглашения ---
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['link'])) {
        $raw = trim($_POST['link']);
        if ($raw !== '' && !preg_match('#^https?://#i', $raw)) $raw = 'https://' . $raw;
        // v1.11.5: хвост "/pigmail.php" снимаем целиком, вместе со слэшем,
        // и dirname НЕ применяем: dirname('/gap') съедал саму папку пути
        // (заявка летела на домен без пути — отсюда честная 404)
        $parts = parse_url($raw);
        $path  = preg_replace('#/?pigmail\.php([/?].*)?$#i', '', $parts['path'] ?? '/');
        $q = [];
        if (!empty($parts['query'])) parse_str($parts['query'], $q);
        $gid  = preg_replace('/[^a-z0-9-]/', '', $q['g'] ?? '');
        $host = strtolower($parts['host'] ?? '');
        $path = trim(str_replace('\\', '/', $path), '/');
        if ($host && (strpos($host, '.') === false || substr($host, -1) === '-')) {
            // Оборванный при копировании домен (пуникод всегда кончается дефисом)
            echo '<p class="err">Похоже, ссылка скопировалась не целиком: домен оборван («'
               . htmlspecialchars($host) . '»). Скопируй строку от начала до конца.</p>';
        } elseif ($gid && $host) {
            gap_join_confirm_form($gid, $host . ($path !== '' ? '/' . $path : ''), $q['n'] ?? '');
            return;
        } else {
            echo '<p class="err">Не понял ссылку — она должна начинаться с https:// и содержать g=…</p>';
        }
    }

    // --- Отправка заявки на вступление ---
    // v1.11.1: флажок «ждём одобрения» ставим только когда конверт реально
    // улетел; при пинг-отказе — форма повторной отправки с галочкой «всё равно»
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['do_join'], $_POST['g'], $_POST['host'])) {
        $gid  = preg_replace('/[^a-z0-9-]/', '', $_POST['g']);
        $host = trim($_POST['host']);
        $name = trim($_POST['name'] ?? '');
        $env = ['v' => GAP_VERSION, 'type' => 'gjoin', 'id' => 'pmt-' . bin2hex(random_bytes(5)),
                'ts' => time(), 'from' => $me, 'to' => 'groups@' . $host,
                'subject' => '', 'body' => $gid];
        $r = gap_send($env, !empty($_POST['force']));
        if ($r['ok']) {
            $gmap[$gid] = ['name' => $name !== '' ? $name : $gid, 'host' => $host, 'wait' => 1];
            gap_json_write("$DIR/mailbox/$who/groups.json", $gmap);
            echo '<p class="ok">✅ Заявка ушла. Если дверь открытая — приветственное письмо придёт сразу, если с одобрением — жди решения владельца.</p>';
        } elseif (!empty($r['confirm'])) {
            echo '<p class="err">❌ ' . htmlspecialchars($r['msg']) . '</p>';
            gap_join_confirm_form($gid, $host, $name, true);
        } else {
            echo '<p class="err">❌ ' . htmlspecialchars($r['msg']) . '</p>';
            gap_join_confirm_form($gid, $host, $name);
        }
    }

    // --- Создание группы ---
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['new_group'])) {
        $name = trim($_POST['gname'] ?? '');
        if ($name === '') {
            echo '<p class="err">Название обязательно</p>';
        } else {
            $gid = 'g-' . bin2hex(random_bytes(4));
            $g = [
                'gid'     => $gid,
                'name'    => mb_substr($name, 0, 60),
                'door'    => ($_POST['door'] ?? '') === 'ask' ? 'ask' : 'open',
                'owner'   => $me,
                'preface' => mb_substr(trim($_POST['preface'] ?? ''), 0, 2000),
                'members' => [$me => time()],
                'pending' => [],
                'msgs'    => [],
            ];
            @mkdir("$DIR/groups", 0755, true);
            gap_json_write(gap_group_path($DIR, $gid), $g);
            $gmap[$gid] = ['name' => $g['name'], 'host' => gap_planet()];
            gap_json_write("$DIR/mailbox/$who/groups.json", $gmap);
            header('Location: ?tab=chats&id=' . $gid); exit;
        }
    }

    // --- Сообщение в группу ---
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['chat_body'], $_POST['g'])) {
        $gid = preg_replace('/[^a-z0-9-]/', '', $_POST['g']);
        if (isset($gmap[$gid]) && trim($_POST['chat_body']) !== '') {
            $env = ['v' => GAP_VERSION, 'type' => 'group', 'id' => 'pmt-' . bin2hex(random_bytes(5)),
                    'ts' => time(), 'from' => $me, 'to' => 'groups@' . $gmap[$gid]['host'],
                    'gid' => $gid, 'gname' => $gmap[$gid]['name'], 'subject' => '',
                    'body' => (string)$_POST['chat_body']];
            // Хост этой группы — мы сами? Тогда без HTTP: конверт сразу в
            // обработчик группы. Иначе письмо застряло бы в собственном ящике,
            // не попав ни в архив, ни к участникам
            $h   = gap_parse_addr($env['to']);
            $own = $h
                && strcasecmp(gap_ascii_host($h['host']), gap_ascii_host($_SERVER['HTTP_HOST'] ?? '')) === 0
                && strcasecmp($h['path'], gap_planet_path()) === 0;
            $r = $own ? gap_group_deliver($env, false) : gap_send($env);
            echo $r['ok'] ? '<p class="ok">✅ ' . htmlspecialchars($r['msg']) . '</p>'
                          : '<p class="err">❌ ' . htmlspecialchars($r['msg']) . '</p>';
        }
    }

    // --- Действия владельца и участника ---
    if (isset($_GET['ap']) || isset($_GET['dn'])) {
        $gid = $_GET['ap'] ?? $_GET['dn'];
        $g = gap_json_read(gap_group_path($DIR, $gid));
        if ($g && ($g['owner'] ?? '') === $me) {
            $addr = (string)$_GET['addr'];
            if (gap_parse_addr($addr)) {
                if (isset($_GET['ap']) && isset($g['pending'][$addr])) {
                    unset($g['pending'][$addr]);
                    $g['members'][$addr] = time();
                    gap_json_write(gap_group_path($DIR, $gid), $g);
                    gap_group_welcome($DIR, $g, $addr);
                }
                if (isset($_GET['dn'])) {
                    unset($g['pending'][$addr]);
                    gap_json_write(gap_group_path($DIR, $gid), $g);
                    // v1.11: не оставляем просителя в вечном ожидании —
                    // мягко сообщаем, что дверь закрыта (без «вам отказали»)
                    gap_send(['v' => GAP_VERSION, 'type' => 'gdeny',
                              'id' => 'pmt-' . bin2hex(random_bytes(5)), 'ts' => time(),
                              'from' => 'groups@' . gap_planet(), 'to' => $addr,
                              'subject' => '', 'body' => $gid . "\n" . ($g['name'] ?? $gid)],
                             true);
                }
            }
        }
        header('Location: ?tab=chats&id=' . urlencode($gid)); exit;
    }
    if (isset($_GET['km'])) {   // выгнать участника
        $gid = preg_replace('/[^a-z0-9-]/', '', $_GET['km']);
        $g = gap_json_read(gap_group_path($DIR, $gid));
        if ($g && ($g['owner'] ?? '') === $me) {
            $addr = (string)$_GET['addr'];
            if (isset($g['members'][$addr])) {
                unset($g['members'][$addr]);
                gap_json_write(gap_group_path($DIR, $gid), $g);
                gap_send(['v' => GAP_VERSION, 'type' => 'personal',
                          'id' => 'pmt-' . bin2hex(random_bytes(5)), 'ts' => time(),
                          'from' => $me, 'to' => $addr,
                          'subject' => 'Вас исключили из группы «' . $g['name'] . '»',
                          'body' => 'Владелец группы «' . $g['name'] . '» исключил твой адрес из списка участников.'],
                         true);
            }
        }
        header('Location: ?tab=chats&id=' . urlencode($gid)); exit;
    }
    if (isset($_GET['gdel'])) {   // удалить группу целиком
        $gid = preg_replace('/[^a-z0-9-]/', '', $_GET['gdel']);
        $g = gap_json_read(gap_group_path($DIR, $gid));
        if ($g && ($g['owner'] ?? '') === $me) {
            @unlink(gap_group_path($DIR, $gid));
        }
        header('Location: ?tab=chats'); exit;
    }
    if (isset($_GET['fg'])) {   // забыть чат: убрать только из своей книги,
        $gid = preg_replace('/[^a-z0-9-]/', '', $_GET['fg']);   // группу на хосте не трогаем
        if (isset($gmap[$gid])) {
            unset($gmap[$gid]);
            gap_json_write("$DIR/mailbox/$who/groups.json", $gmap);
        }
        header('Location: ?tab=chats'); exit;
    }
    if (isset($_GET['leave'])) {   // выйти из группы
        $gid = preg_replace('/[^a-z0-9-]/', '', $_GET['leave']);
        if (isset($gmap[$gid])) {
            gap_send(['v' => GAP_VERSION, 'type' => 'gleave', 'id' => 'pmt-' . bin2hex(random_bytes(5)),
                      'ts' => time(), 'from' => $me, 'to' => 'groups@' . $gmap[$gid]['host'],
                      'subject' => '', 'body' => $gid]);
            unset($gmap[$gid]);
            gap_json_write("$DIR/mailbox/$who/groups.json", $gmap);
            header('Location: ?tab=chats'); exit;
        }
    }

    // --- Лента выбранного чата ---
    $id = preg_replace('/[^a-z0-9-]/', '', $_GET['id'] ?? '');
    if ($id && isset($gmap[$id])) {
        echo '<p><a href="?tab=chats">← ко всем чатам</a>'
           . ' · <a href="?tab=chats&leave=' . urlencode($id) . '">🚪 выйти из группы</a></p>';
        echo '<h3>💬 ' . htmlspecialchars($gmap[$id]['name']) . '</h3>';

        $files = glob("$DIR/mailbox/$who/*.json") ?: [];
        $rows = [];
        foreach ($files as $f) {
            $e = gap_json_read($f);
            if (($e['type'] ?? '') === 'group' && ($e['gid'] ?? '') === $id) {
                $rows[] = ['f' => $f, 'e' => $e];
            }
        }
        usort($rows, function ($a, $b) { return filemtime($a['f']) - filemtime($b['f']); });

        // Ждём одобрения: заявка отправлена, но писем группы в ящике ещё нет
        $wait    = !empty($gmap[$id]['wait']);
        $closed  = !empty($gmap[$id]['closed']);
        $waiting = $wait && !$rows;
        if ($wait && $rows) {   // письмо группы пришло — значит, нас приняли
            unset($gmap[$id]['wait'], $gmap[$id]['closed']);
            gap_json_write("$DIR/mailbox/$who/groups.json", $gmap);
        }
        // Настоящее имя чата подтягиваем из писем: заявка знает только номер,
        // а каждое письмо группы несёт gname
        foreach ($rows as $r) {
            $gn = trim((string)($r['e']['gname'] ?? ''));
            if ($gn !== '' && ($gmap[$id]['name'] === $id || ($gmap[$id]['name'] ?? '') === '')) {
                $gmap[$id]['name'] = $gn;
                gap_json_write("$DIR/mailbox/$who/groups.json", $gmap);
                break;
            }
        }
        if ($waiting) {
            echo '<p class="mut">⏳ Заявка отправлена — ждём одобрения владельца. Лента и поле для сообщений появятся после принятия.</p>';
        } elseif ($closed && !$rows) {
            echo '<p class="err">🚪 Дверь закрыта: заявку пока не одобрили. Чат можно забыть кнопкой «✖» — а позже попросить у владельца свежую ссылку и подать заявку снова.</p>';
        } elseif (!$rows) {
            echo '<p class="mut">Пока тихо. Напиши первым!</p>';
        }
        foreach ($rows as $r) {
            echo '<div class="msg"><span class="mut">' . date('d.m H:i', filemtime($r['f'])) . ' · '
               . htmlspecialchars(gap_pretty_addr($r['e']['from'] ?? '?')) . '</span><br>'
               . nl2br(htmlspecialchars($r['e']['body'] ?? '')) . '</div>';
        }

        if (!$waiting && (!$closed || $rows)) {
            echo '<form method="POST">'
               . '<input type="hidden" name="g" value="' . htmlspecialchars($id) . '">'
               . '<textarea name="chat_body" rows="3" placeholder="Сообщение в группу" required></textarea>'
               . '<button class="btn">В группу</button></form>';
        }

        // Панель владельца: ссылка, участники, заявки, удаление
        $g = gap_json_read(gap_group_path($DIR, $id));
        if ($g && ($g['owner'] ?? '') === $me) {
            $link = 'https://' . gap_planet() . '/pigmail.php?tab=join&g=' . $id
                  . '&n=' . rawurlencode($g['name'] ?? ($gmap[$id]['name'] ?? ''));
            echo '<div class="panel"><b>🛠 Панель владельца</b><br>'
               . '<span class="mut">Ссылка-приглашение (скопируй и отправь любым способом):</span><br>'
               . '<code>' . htmlspecialchars($link) . '</code><br>'
               . '<span class="mut">Дверь: ' . ($g['door'] === 'open' ? 'открытая (по ссылке сразу)' : 'с одобрения владельца') . '</span></div>';
            if (!empty($g['pending'])) {
                echo '<div class="panel"><b>Хотят войти:</b>';
                foreach ($g['pending'] as $addr => $ts) {
                    echo '<p>' . htmlspecialchars(gap_pretty_addr($addr))
                       . ' · <a href="?tab=chats&ap=' . $id . '&addr=' . urlencode($addr) . '">✅ принять</a>'
                       . ' · <a href="?tab=chats&dn=' . $id . '&addr=' . urlencode($addr) . '">✖ отказать</a></p>';
                }
                echo '</div>';
            }
            echo '<div class="panel"><b>Участники:</b>';
            foreach ($g['members'] as $addr => $ts) {
                echo '<p>' . htmlspecialchars(gap_pretty_addr($addr));
                if ($addr !== $me) echo ' · <a href="?tab=chats&km=' . $id . '&addr=' . urlencode($addr) . '">выгнать</a>';
                echo '</p>';
            }
            echo '</div>';
            echo '<p><a href="?tab=chats&gdel=' . $id . '">🗑 удалить группу целиком</a></p>';
        }
        return;
    }

    // --- Список моих чатов + создание + вступление ---
    echo '<h3>💬 Чаты</h3>';
    if ($gmap) {
        echo '<ul>';
        foreach ($gmap as $gid => $info) {
            echo '<li><a href="?tab=chats&id=' . urlencode($gid) . '">'
               . (!empty($info['closed']) ? '🚪 ' : '') . htmlspecialchars($info['name']) . '</a>'
               . ' · <a href="?tab=chats&fg=' . urlencode($gid) . '" title="Убрать из моей книги, группу на хосте не трогает">✖</a></li>';
        }
        echo '</ul>';
    } else {
        echo '<p class="mut">Ты пока ни в одной группе. Создай свою или вступи по ссылке.</p>';
    }

    echo '<div class="panel"><b>Создать группу</b>
    <form method="POST">
      <input name="gname" placeholder="Название группы" required>
      <textarea name="preface" rows="3" placeholder="Предисловие — что за группа, о чём. Его увидит каждый новичок"></textarea>
      <label style="display:block;margin:4px 0;font-size:14px">
        <input type="radio" name="door" value="open" checked style="display:inline-block;width:auto;margin:0 6px 0 0">
        Вход по ссылке — сразу</label>
      <label style="display:block;margin:4px 0;font-size:14px">
        <input type="radio" name="door" value="ask" style="display:inline-block;width:auto;margin:0 6px 0 0">
        Вход по ссылке — с моего одобрения</label>
         <button class="btn" name="new_group" value="1">Создать</button>
    </form></div>';

    echo '<div class="panel"><b>Вступить по ссылке</b>
    <form method="POST">
      <input name="link" placeholder="Вставь сюда ссылку-приглашение" required>
      <button class="btn">Разобрать ссылку</button>
    </form></div>';
}

function gap_tab_write(?array $sent): void {
    global $DIR;

    if ($sent) {
        echo $sent['ok']
            ? '<p class="ok">✅ ' . htmlspecialchars($sent['msg']) . '</p>'
            : '<p class="err">❌ ' . htmlspecialchars($sent['msg']) . '</p>';
    }

    $confirm = $sent && !empty($sent['confirm']);

    $to    = $confirm && isset($_POST['to'])      ? $_POST['to']      : ($_GET['to'] ?? '');
    $subj  = $confirm && isset($_POST['subject']) ? $_POST['subject'] : ($_GET['subject'] ?? '');
    $body  = $confirm && isset($_POST['body'])    ? $_POST['body']    : '';
    $reply = $_GET['reply'] ?? '';

    // Выбор контакта кликом; сортировка по свежести
    $contacts = gap_json_read("$DIR/contacts.json", []);
    arsort($contacts);
    if ($contacts) {
        echo '<p class="mut">Выбрать контакт:</p><p>';
        foreach ($contacts as $addr => $ts) {
            echo '<a class="chip" href="?tab=write&to=' . urlencode($addr) . '">'
               . htmlspecialchars(gap_pretty_addr($addr)) . '</a> ';
        }
        echo '</p><hr>';
    }

    $opts = '';
    foreach ($contacts as $addr => $ts) {
        $opts .= '<option value="' . htmlspecialchars($addr) . '">';
    }

    echo '<form method="POST">'
       . '<input name="to" list="gap-addrs" placeholder="Кому: ящик@планета/путь" value="' . htmlspecialchars($to) . '" required>'
       . '<datalist id="gap-addrs">' . $opts . '</datalist>'
       . '<input name="subject" placeholder="Тема" value="' . htmlspecialchars($subj) . '">'
       . '<textarea name="body" rows="7" placeholder="Текст письма">' . htmlspecialchars($body) . '</textarea>'
       . '<input name="att" placeholder="Ссылки на фото/аудио — по одной в строке">'
       . '<input type="hidden" name="reply_to" value="' . htmlspecialchars($reply) . '">';
    if ($confirm) {
        echo '<label style="margin:4px 0;font-size:14px">'
           . '<input type="checkbox" name="force" value="1" style="display:inline-block;width:auto;margin:0 6px 0 0">'
           . 'Всё равно отправить — может, планета просто спит</label>';
    }
    echo '<button class="btn">Отправить</button></form>';
}
