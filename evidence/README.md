# Kanıtlar (`evidence/`)

İzole sanal laboratuvar testlerinden (`S1–S6`) ve iki dilli interaktif simülasyondan elde edilen doğrulanabilir kanıt dosyaları bu dizinde yer alır.

| Klasör | İçerik |
|---|---|
| [`logs/`](logs/) | `fw01` ve `siem01` doğrulama çıktıları (`01_fw01_verification.txt`), `S1–S5` Elasticsearch ECS JSON örnekleri ve Kibana eşik uyarı geçmişi |
| [`pcap/`](pcap/) | Senaryolar sırasında yakalanmış paket kayıtları (`S1_port_scan.pcap` .. `S5_eicar.pcap`) |
| [`measurements/`](measurements/) | `iperf3` temel (`24.1 Mbps`) ve yük altı (`9.11 Mbps`) çıktıları, `tcpreplay` çıktısı ve `S6_eps_latency.md` (`750 EPS`, `463.3 ms` P50 gecikme) |
| [`screenshots/`](screenshots/) | OPNsense konsolu, 4 canlı Kibana panosu (`P1–P4`), 3 eşik kuralı ve iki dilli interaktif simülasyonun (`08_simulation_tr.png`, `09_simulation_en.png`) ekran görüntüleri |
