<?php
/**
 * fw01 (OPNsense 26.7) - Tekrarlanabilir Laboratuvar Yapilandirma Betigi
 *
 * Bu betik:
 * 1. Sistem (hostname, saat dilimi) ve yalnizca LAN uzerinden yonetim (WebGUI/SSH)
 *    ayarlarini uygular.
 * 2. WAN, LAN, DMZ (opt1) ve ATTACK (opt2) arayuz adlarini/ozelliklerini duzenler.
 * 3. ATTACK -> DMZ (web01) icin HTTP (80) ve SSH (2222 -> 22) NAT port yonlendirmelerini ekler.
 * 4. Bolgeler arasi guvenlik duvarı kurallarini (varsayilan olarak reddet + loglama) tanimlar.
 * 5. Suricata IDS (ET Open imzalari, Hyperscan, EVE Syslog) ayarlarini etkinlestirir.
 * 6. Merkezi ELK SIEM'e (192.168.10.10) UDP 5514 (filterlog) ve UDP 5515 (suricata)
 *    uzak Syslog hedeflerini ekler.
 *
 * Kullanim (fw01 uzerinde root olarak):
 *   php /tmp/configure-fw01.php
 */

require_once("util.inc");
require_once("config.inc");
require_once("script/load_phalcon.php");

use OPNsense\Core\Config;
use OPNsense\Firewall\DNat;
use OPNsense\Firewall\Filter;
use OPNsense\IDS\IDS;
use OPNsense\Syslog\Syslog;

echo "=== 1. Sistem ve Arayuz Ayarlari Uygulanıyor ===\n";
$config['system']['hostname'] = 'fw01';
$config['system']['domain'] = 'lab.local';
$config['system']['timezone'] = 'Europe/Istanbul';

// Guvenli varsayilan: Yonetim arayuzleri yalnizca LAN (192.168.10.1) uzerinde dinler
$config['system']['webgui']['interfaces'] = 'lan';
$config['system']['ssh']['enabled'] = 'enabled';
$config['system']['ssh']['permitrootlogin'] = '1';
$config['system']['ssh']['interfaces'] = 'lan';

// VirtualBox NAT (10.0.2.0/24) uyumlulugu icin WAN uzerindeki RFC1918 engelini kaldir
unset($config['interfaces']['wan']['blockpriv']);
unset($config['interfaces']['wan']['blockbogons']);

// Bolge adlari
$config['interfaces']['opt1']['descr'] = 'DMZ';
$config['interfaces']['opt1']['enable'] = '1';
$config['interfaces']['opt2']['descr'] = 'ATTACK';
$config['interfaces']['opt2']['enable'] = '1';

write_config("Lab system, LAN-only management, and zone interface names");
Config::getInstance()->forceReload();

// ---------------------------------------------------------------------------
// 2. Destination NAT (Port Forward: ATTACK -> DMZ web01)
// ---------------------------------------------------------------------------
echo "=== 2. NAT Port Yonlendirmeleri Tanimlaniyor ===\n";
$dnat = new DNat();
$natTargets = [
    'NAT-ATTACK-TO-DMZ-HTTP' => ['dst_port' => '80',   'local_port' => '80', 'seq' => '1'],
    'NAT-ATTACK-TO-DMZ-SSH'  => ['dst_port' => '2222', 'local_port' => '22', 'seq' => '2'],
];

// Mevcut ayni isimli kurallari temizle (idempotent)
foreach ($dnat->rule->iterateItems() as $uuid => $node) {
    if (array_key_exists((string)$node->descr, $natTargets)) {
        $dnat->rule->del($uuid);
    }
}

foreach ($natTargets as $descr => $cfg) {
    $rule = $dnat->rule->Add();
    $rule->sequence = $cfg['seq'];
    $rule->disabled = '0';
    $rule->interface = 'opt2';
    $rule->ipprotocol = 'inet';
    $rule->protocol = 'tcp';
    $rule->source->network = 'any';
    $rule->destination->network = 'opt2ip';
    $rule->destination->port = $cfg['dst_port'];
    $rule->target = '172.16.20.10';
    $rule->{'local-port'} = $cfg['local_port'];
    $rule->log = '1';
    $rule->pass = '';
    $rule->descr = $descr;
}

$valMsgs = $dnat->performValidation();
if (count($valMsgs) > 0) {
    foreach ($valMsgs as $m) {
        fwrite(STDERR, "[DNat Dogrulama Hatasi] " . $m->getField() . ": " . $m->getMessage() . "\n");
    }
    exit(1);
}
$dnat->serializeToConfig();
Config::getInstance()->save();

// ---------------------------------------------------------------------------
// 3. Bolgeler Arasi Firewall Kurallari (OPNsense MVC Filter)
// ---------------------------------------------------------------------------
echo "=== 3. Firewall Erisim Kurallari Tanimlaniyor ===\n";
$filter = new Filter();
$fwRules = [
    [
        'sequence' => '100', 'action' => 'pass', 'interface' => 'opt2', 'protocol' => 'TCP',
        'source_net' => 'opt2', 'destination_net' => '172.16.20.10', 'destination_not' => '0',
        'destination_port' => '80', 'log' => '1', 'description' => 'PASS-ATTACK-TO-DMZ-HTTP',
    ],
    [
        'sequence' => '110', 'action' => 'pass', 'interface' => 'opt2', 'protocol' => 'TCP',
        'source_net' => 'opt2', 'destination_net' => '172.16.20.10', 'destination_not' => '0',
        'destination_port' => '22', 'log' => '1', 'description' => 'PASS-ATTACK-TO-DMZ-SSH',
    ],
    [
        'sequence' => '120', 'action' => 'block', 'interface' => 'opt2', 'protocol' => 'any',
        'source_net' => 'opt2', 'destination_net' => 'lan', 'destination_not' => '0',
        'destination_port' => '', 'log' => '1', 'description' => 'BLOCK-ATTACK-TO-LAN',
    ],
    [
        'sequence' => '130', 'action' => 'block', 'interface' => 'opt2', 'protocol' => 'any',
        'source_net' => 'opt2', 'destination_net' => 'any', 'destination_not' => '0',
        'destination_port' => '', 'log' => '1', 'description' => 'BLOCK-ATTACK-DEFAULT-DENY',
    ],
    [
        'sequence' => '200', 'action' => 'pass', 'interface' => 'opt1', 'protocol' => 'UDP',
        'source_net' => '172.16.20.10', 'destination_net' => '192.168.10.10', 'destination_not' => '0',
        'destination_port' => '5516', 'log' => '1', 'description' => 'PASS-DMZ-WEB01-TO-SIEM-SYSLOG',
    ],
    [
        'sequence' => '210', 'action' => 'block', 'interface' => 'opt1', 'protocol' => 'any',
        'source_net' => 'opt1', 'destination_net' => 'lan', 'destination_not' => '0',
        'destination_port' => '', 'log' => '1', 'description' => 'BLOCK-DMZ-TO-LAN',
    ],
    [
        'sequence' => '220', 'action' => 'pass', 'interface' => 'opt1', 'protocol' => 'TCP',
        'source_net' => 'opt1', 'destination_net' => 'lan', 'destination_not' => '1',
        'destination_port' => '80', 'log' => '0', 'description' => 'PASS-DMZ-TO-INTERNET-HTTP',
    ],
    [
        'sequence' => '221', 'action' => 'pass', 'interface' => 'opt1', 'protocol' => 'TCP',
        'source_net' => 'opt1', 'destination_net' => 'lan', 'destination_not' => '1',
        'destination_port' => '443', 'log' => '0', 'description' => 'PASS-DMZ-TO-INTERNET-HTTPS',
    ],
    [
        'sequence' => '222', 'action' => 'pass', 'interface' => 'opt1', 'protocol' => 'UDP',
        'source_net' => 'opt1', 'destination_net' => 'lan', 'destination_not' => '1',
        'destination_port' => '53', 'log' => '0', 'description' => 'PASS-DMZ-TO-INTERNET-DNS',
    ],
    [
        'sequence' => '230', 'action' => 'block', 'interface' => 'opt1', 'protocol' => 'any',
        'source_net' => 'opt1', 'destination_net' => 'any', 'destination_not' => '0',
        'destination_port' => '', 'log' => '1', 'description' => 'BLOCK-DMZ-DEFAULT-DENY',
    ],
];

$managedDescriptions = array_column($fwRules, 'description');
foreach ($filter->rules->rule->iterateItems() as $uuid => $node) {
    if (in_array((string)$node->description, $managedDescriptions, true)) {
        $filter->rules->rule->del($uuid);
    }
}

foreach ($fwRules as $r) {
    $node = $filter->rules->rule->Add();
    $node->enabled = '1';
    $node->statetype = 'keep';
    $node->sequence = $r['sequence'];
    $node->action = $r['action'];
    $node->quick = '1';
    $node->interfacenot = '0';
    $node->interface = $r['interface'];
    $node->direction = 'in';
    $node->ipprotocol = 'inet';
    $node->protocol = $r['protocol'];
    $node->source_net = $r['source_net'];
    $node->source_not = '0';
    $node->source_port = '';
    $node->destination_net = $r['destination_net'];
    $node->destination_not = $r['destination_not'];
    $node->destination_port = $r['destination_port'];
    $node->log = $r['log'];
    $node->description = $r['description'];
}

$valMsgs = $filter->performValidation();
if (count($valMsgs) > 0) {
    foreach ($valMsgs as $m) {
        fwrite(STDERR, "[Filter Dogrulama Hatasi] " . $m->getField() . ": " . $m->getMessage() . "\n");
    }
    exit(1);
}
$filter->serializeToConfig();
Config::getInstance()->save();

// ---------------------------------------------------------------------------
// 4. Suricata IDS/IPS Yapilandirmasi (OPNsense MVC IDS)
// ---------------------------------------------------------------------------
echo "=== 4. Suricata IDS ve ET Open Kural Setleri Yapilandiriliyor ===\n";
$ids = new IDS();
$ids->general->enabled = '1';
$ids->general->mode = 'pcap'; // PCAP live mode (IDS)
$ids->general->interfaces = 'opt2,opt1';
$ids->general->homenet = '192.168.10.0/24,172.16.20.0/24';
$ids->general->MPMAlgo = 'hs'; // Hyperscan
$ids->general->syslog = '0';
$ids->general->syslog_eve = '1';
$ids->general->eveLog->http->enable = '1';
$ids->general->eveLog->http->extended = '1';

$etOpenRules = [
    'opnsense.test.rules',
    'emerging-scan.rules',
    'emerging-web_server.rules',
    'emerging-web_specific_apps.rules',
    'emerging-sql.rules',
    'emerging-user_agents.rules',
    'emerging-dos.rules',
    'emerging-exploit.rules',
    'emerging-malware.rules',
    'emerging-info.rules',
    'emerging-policy.rules',
    'emerging-attack_response.rules',
];

$existingFiles = [];
foreach ($ids->files->file->iterateItems() as $uuid => $fnode) {
    $fname = (string)$fnode->filename;
    $existingFiles[$fname] = $fnode;
}
foreach ($etOpenRules as $fname) {
    if (isset($existingFiles[$fname])) {
        $existingFiles[$fname]->enabled = '1';
    } else {
        $fnode = $ids->files->file->Add();
        $fnode->filename = $fname;
        $fnode->enabled = '1';
    }
}

$valMsgs = $ids->performValidation();
if (count($valMsgs) > 0) {
    foreach ($valMsgs as $m) {
        fwrite(STDERR, "[IDS Dogrulama Hatasi] " . $m->getField() . ": " . $m->getMessage() . "\n");
    }
    exit(1);
}
$ids->serializeToConfig();
Config::getInstance()->save();

// ---------------------------------------------------------------------------
// 5. Merkezi SIEM'e Uzak Syslog Hedefleri (OPNsense MVC Syslog)
// ---------------------------------------------------------------------------
echo "=== 5. Uzak Syslog Hedefleri (192.168.10.10:5514/5515) Ekleniyor ===\n";
$syslog = new Syslog();
$syslogTargets = [
    'SIEM-Firewall-Filterlog' => ['program' => 'filterlog', 'port' => '5514'],
    'SIEM-Suricata-EVE'       => ['program' => 'suricata',  'port' => '5515'],
];

foreach ($syslog->destinations->destination->iterateItems() as $uuid => $dnode) {
    if (array_key_exists((string)$dnode->description, $syslogTargets)) {
        $syslog->destinations->destination->del($uuid);
    }
}

foreach ($syslogTargets as $descr => $scfg) {
    $dest = $syslog->destinations->destination->Add();
    $dest->enabled = '1';
    $dest->transport = 'udp4';
    $dest->program = $scfg['program'];
    $dest->hostname = '192.168.10.10';
    $dest->port = $scfg['port'];
    $dest->rfc5424 = '0';
    $dest->description = $descr;
}

$valMsgs = $syslog->performValidation();
if (count($valMsgs) > 0) {
    foreach ($valMsgs as $m) {
        fwrite(STDERR, "[Syslog Dogrulama Hatasi] " . $m->getField() . ": " . $m->getMessage() . "\n");
    }
    exit(1);
}
$syslog->serializeToConfig();
Config::getInstance()->save();

echo "=== YAPILANDIRMA XML'E BASARIYLA KAYDEDILDI ===\n";
