# Wazuh · Windows EventChannel

[local_rules.xml](local_rules.xml) กำหนด rule ID `100473` เป็นลูกของ `60154` ซึ่งจำแนกเหตุการณ์เปลี่ยนสมาชิกกลุ่ม Administrators ใน ruleset อ้างอิง Wazuh 4.14.11 กฎท้องถิ่นเจาะจง Event ID `4732` และ SID `S-1-5-32-544` ผลนี้เป็นสัญญาณจากเหตุการณ์เดียว การจับคู่เซสชันและใบอนุมัติอยู่ใน Python [Windows Security rules v4.14.11](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0580-win-security_rules.xml) · [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)

## ติดตั้งกฎ

ตรวจว่า ID `100473` ยังว่างและ parent `60154` ตรงกับ ruleset ของเวอร์ชันที่ใช้ เพิ่ม XML นี้เป็นไฟล์ใหม่ภายใน `/var/ossec/etc/rules/` บน Manager เพื่อเก็บกฎเดิมไว้ครบ จากราก repo บน Linux Manager ใช้

```bash
sudo install -o root -g wazuh -m 0640 wazuh/local_rules.xml /var/ossec/etc/rules/100473-soc-lab.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

สำหรับ Docker คัดลอกไฟล์เดียวกันไปยัง `/var/ossec/etc/rules/` ใน container ของ `wazuh.manager` ซึ่งอยู่ใน volume ของ Manager เรียก `wazuh-analysisd -t` ด้วย `docker compose exec` แล้วใช้ `docker compose restart wazuh.manager` จากโฟลเดอร์ Compose [Single-node Compose v4.14.11](https://github.com/wazuh/wazuh-docker/blob/v4.14.11/single-node/docker-compose.yml)

## ตรวจ decoder และทดสอบสามกรณี

ดึง payload EventChannel จากเหตุการณ์ที่เก็บจริง โดยใช้ `full_log` เมื่อเป็น JSON หรือใช้ object `data.win` ที่เก็บแล้ว ตัวอย่างนี้อ่าน 4732 แรกจากสำเนา archives บน Manager และแสดงเฉพาะ payload ที่จะให้ logtest

```bash
jq -cn 'first(inputs | select((.data.win.system.eventID | tostring) == "4732")
  | ((try (.full_log | fromjson) catch null) // {win: .data.win}))' lab-input/archives.json
sudo /var/ossec/bin/wazuh-logtest
```

วาง payload หนึ่งบรรทัด ตรวจ Phase 2 ว่ามี `win.system.eventID` และ `win.eventdata.targetSid` แล้วดู Phase 3 เวอร์ชันที่ CLI ใช้ generic JSON decoder อาจเห็นชื่อฟิลด์แต่ไม่เข้า parent ของ Windows EventChannel หากพบข้อจำกัดนี้ ใช้ **Manager สำหรับทดสอบแบบแยก** และให้ rule `60000` ในสำเนา `0575-win-base_rules.xml` ใช้ `<decoded_as>json</decoded_as>` พร้อมเอา `<category>ossec</category>` ออกชั่วคราวตามแนวทางของ Wazuh ทดสอบกฎกับ JSON แล้วคืนไฟล์เวอร์ชันเดิม การยืนยัน decoder จริงใช้เหตุการณ์ที่ Agent ส่งเข้า Manager และตรวจ `decoder.name` ใน archives [Wazuh logtest](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html) · [ข้อจำกัด EventChannel และแนวทางใช้ JSON ใน logtest](https://github.com/wazuh/wazuh/discussions/25405)

ใช้ payload สังเคราะห์จากราก repo บน Manager ทดสอบ

```bash
sudo /var/ossec/bin/wazuh-logtest < wazuh/logtest/synthetic-eventchannel.jsonl
```

| บรรทัด | เคส | ผลคาดหวังสำหรับกฎท้องถิ่น |
| ---: | --- | --- |
| 1 | 4732 เพิ่มสมาชิก Administrators | rule ID `100473` |
| 2 | 4732 เพิ่มสมาชิก Users | ไม่ตรงกับ `100473` |
| 3 | 4624 ล็อกอินสำเร็จ | ไม่ตรงกับ `100473` |

กรณี 2 และ 3 อาจตรงกับกฎมาตรฐานอื่น ชุด [expected.json](logtest/expected.json) ใช้ตรวจเฉพาะกฎนี้ และมี Python test ตรวจชื่อฟิลด์กับเงื่อนไข XML ครบทั้งสามกรณี การทดสอบบน Wazuh Manager และ rule IDs ที่สังเกตจริงยังรอทำในแล็บ
