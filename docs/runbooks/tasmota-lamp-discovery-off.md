# Runbook — Tasmota 燈具關閉自己的 HA discovery（jcom）

**日期：** 2026-12-06（改動約 07:25–07:33，Asia/Taipei）
**叢集：** jcom（生產）
**誰做的：** `fleet-ops-b5 [469889]`，依 ferry133 當日在 console 的指示
**這個 repo 裡沒有對應的 commit**——改動全部落在燈具的韌體設定與 mosquitto 的 retained 訊息上，Git 裡看不到。這份檔案是它唯一的紀錄。

## 改了什麼

1. 對 12 盞線上的 Tasmota 燈各送一次 `SetOption19 0`：燈不再自己發 Home Assistant 的 discovery 設定。
2. 燈關掉 discovery 時會清掉自己留在 broker 上的設定，所以接著把改動前備份的設定重新發回 broker（retained）。
   燈的那一份（`homeassistant/light/<id>_LI_1/config`）把 `val_tpl` 改成 `stat_val_tpl`，其餘原樣。

改動的 12 盞：`kitchen_ceiling_lamp`、`master_bedroom_floor_lamp`、`playroom_ceiling_lamp`、`livingroom_table_lamp`、
`bathroom2F_lamp`、`guest_bathroom_lamp`、`stair_wall_lamp`、`dining_room_ceiling_lamp`、`studyroom_floor_lamp`、
`studyroom_ceiling_lamp`、`bedroom2_floor_lamp`、`Hallway2F_wall_lamp`。

## 為什麼

燈自己發的設定用 `val_tpl`，HA 讀不到開關狀態；2026-11-02 曾把 broker 上那一份手改成 `stat_val_tpl`。
韌體每次 MQTT 重新連線都會重發設定，把手改的蓋回去。12-06 量到 13 盞燈的 uptime 都是 21 天，
也就是 11-15 前後同時重開機，那一次把 11-02 的修正蓋掉了。關掉燈自己的 discovery，broker 上那一份才留得住。

## 當天量到的

- 每盞燈：`SetOption19` 讀回 OFF；`FullTopic` 仍是 `%topic%/%prefix%/`；uptime 連續（沒有重開機）；`SetOption59` 仍是 ON。
- broker：52 份設定都在，13 份燈的設定全部是 `stat_val_tpl`。
- HA：52 個實體保留原來的 id 與建立日期；13 盞燈對語音助理的開放設定還在。
- 切換驗收（同日 13:15–13:30，ferry133 從 Element 請 im-jcom 開關 `kitchen_ceiling_lamp`）：HA 回 `action_done`，開、關各一次。

## 沒量到的

- HA 的 HomeKit Bridge 在實體短暫移除又加回時有沒有受影響。
- 13:30 那次「關」之後沒有另外取狀態快照。

## 還沒做的

- **`bedroom1_floor_lamp` 當天離線，沒有動到。** 它的 `SetOption19` 還是開著的，回線時會把自己那一份蓋回 `val_tpl`。
  它回線之後要對它補做同樣兩步。

## 副作用

每盞燈的 status 感測器（韌體版本、uptime 那一個）在 discovery 關掉後不再更新。

## 怎麼還原

對那盞燈送 `SetOption19 1`（topic `<燈名>/cmnd/SetOption19`，payload `1`）。它會自己重發原本的設定，也就是回到 `val_tpl`。

## 之後新增或重設一盞燈時

新燈預設 `SetOption19` 是開的，會自己發 `val_tpl` 的設定。要讓它跟其他燈一致：
先把它自己發的設定存下來，送 `SetOption19 0`，再把存下來的設定以 retained 發回去，燈的那一份改用 `stat_val_tpl`。
