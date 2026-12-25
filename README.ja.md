# パケットの経路図と再生 — `pcap-path.py`

[English](README.md)

pcap / pcapng を渡すと、**通信の経路図を描き、その上でパケットを再生できる HTML** を 1 ファイルで出す。
標準ライブラリだけで動くので、`pcap-path.py` だけコピーすれば別の環境でも使える。`tshark` があれば Info 列も載せる。
パケットをネットワークへ送ることはない。画面、コマンドの出力、ソースはすべて英語。

```bash
# 1 ファイルだけ
python3 pcap-path.py capture.pcapng -o out.html

# 複数の採取点を重ねる (ホスト:採取点=ファイル)。同じホストで採ったものは同じホスト名にする
python3 pcap-path.py esx2:vpcvm1=a.pcapng esx2:vmnic1=b.pcapng esx1:vna=c.pcapng -o out.html \
    --name 00:50:56:00:00:01=vna1 --name 10.20.0.11=vpcvm1

# ディレクトリごと。ファイル名に esx1 などがあればホスト名として読む
python3 pcap-path.py captures/ --ip 10.40.0.100
```

| オプション | 用途 |
|---|---|
| `--ip` / `--port` | 関わる通信だけに絞る (NAT の後の姿も含めて残る) |
| `--from TIME` / `--to TIME` | この時間帯だけを解析する。`14:05`、`14:05:30.5`、`"2026-01-31 14:05"`、または採取開始からの秒数 (`90`) |
| `--tz +09:00` | `--from` / `--to` と画面の時刻のタイムゾーン (既定はこのマシンのもの) |
| `--name IPまたはMAC=名前` / `--names FILE` | 図に出す名前。同じ名前にした MAC は 1 台にまとまる |
| `--max-packets N` | HTML に入れるパケット数の上限 (既定 40000)。解析は全件で行う |
| `--no-tshark` / `--no-clock` | tshark を使わない / 時計のずれを補正しない |
| `--good [ホスト:採取点=]FILE` | 正常時のキャプチャ (複数可、ディレクトリ可)。違いを一覧にする |
| `--extract FILE` / `--around SEC` | 問題の前後 (既定 2 秒) の元パケットだけを pcapng に書き出す |
| `--anonymize` | アドレスと名前を置き換える。対応表は `出力名.key.txt` |
| `--serve [ADDR:]PORT` | アップロード画面を出す (下の「VM に置いて使う」) |

**分かること:** 通った装置の並び、NAT の前後、トンネル (GENEVE / VXLAN / GRE / IPIP) と MPLS ラベルの区間、区間ごとの所要時間、
途中で見えなくなったパケット、応答の無い要求、再送、RST、ICMP エラー (MTU 不足など)、MAC の入れ替わり (切り替わり / IP 重複)、
LB の表側と裏側の接続の対応、TLS / DNS の失敗、BGP / BFD の切断。

**時間帯の指定 (`--from` / `--to`):** 範囲外のパケットは読み飛ばすので、大きなキャプチャでも速く、メモリも少なくて済む
(実測: 30 万パケット、256 MB のうち 20 秒分だけなら 2 秒、200 MB)。時刻はファイルに書かれたもの (時計のずれの補正前) で判定する。
日付を省くと採取を始めた日とみなし、日付をまたぐ範囲も指定できる。`--good` には効かない (正常時は全体を使う)。

**TLS / DNS / BGP / BFD の検出:**

| | 検出するもの |
|---|---|
| TLS | アラートの理由 (証明書の期限切れ、CA が信頼されていない、版や暗号が合わないなど) とどちらが送ったか、ClientHello の後の切断や無応答、TLS ではない応答。サーバー名 (SNI) も出す |
| DNS | SERVFAIL、REFUSED、NXDOMAIN など。逆引きと、検索サフィックスを付けた試行の空振りは Info に分ける |
| BGP | NOTIFICATION の理由と送信元、NOTIFICATION なしの切断、無言のまま新しい接続に置き換わったもの。次に確立するまでの時間も出す |
| BFD | 切断の理由と先に検知した側、相手の最後のパケットまでの時間、復旧までの時間。GENEVE の中の BFD (NSX の TEP 間) も見る |

- TLS 1.3 では、クライアントが断った理由は暗号化されていて読めない (「refused by the client」と出る)。クライアント側のログを見ること。監視の接続確認でも同じ形になる。
- TLS のサーバー名は ClientHello が 2 つのパケットに分かれると読めないことがある。DoH / DoT の中の DNS は見えない。
- BGP は TCP 179、BFD は UDP 3784 / 4784 / 6784 / 7784 だけを見る。

**図の見方:** 丸の番号は採取点 (パケットを採った場所)。名前は図のすぐ下の「Capture points」に出る。同じ採取点を何度も通るときは、同じ番号が何度も出る。
再生ではパケットが番号を順にたどり、通った跡が線で残る。見えるように遅くしてあり、実際の経過時間は図の左上と表の Elapsed に出る。

**パケットコメント:** pcapng のコメントは残る。左の一覧「Packet comments」から該当のパケットへ飛べ、詳細では採取点ごとに表示する。
Filter 欄での検索にも掛かる。ファイルとインターフェースのコメントは「Capture points」タブに出る。
pktcap-uw が全パケットに付ける `CAPPT ...` (採取点、SRCPORT、VNI など) は一覧に数えない。詳細の「Show pktcap-uw metadata」で表示する。

**正常時との比較 (`--good`):**

```bash
python3 pcap-path.py ng/ --good ok/ -o diff.html        # 同じ場所で採り、ファイル名もそろえると比べやすい
```

左上の「Differences from the good run」に、経路、損失、無応答、NAT、トンネル、RST、再送、応答時間、IP を持つ MAC の違いが出る。
右上のボタンで正常時と異常時の図を切り替えられる。相手とサービスのポートが同じ会話どうしを比べる (クライアントの IP だけ違うときも対応付ける)。
時間は 2 倍以上かつ 0.3 ms 以上 (時計の違うホスト間は 2 ms 以上) の差だけを「悪化」とする。採取点が違うと、経路の差は判定しない。

**元データは変更しない:** 入力は読み取り専用で開く。出力先 (`-o`、`--extract`、匿名化の対応表) が入力ファイルや `--names` のファイルと同じならエラーで止まる。
画面での名前の変更も元データには書き込まず、保存は別ファイルのダウンロードになる。それ以外の既存ファイル (前回の HTML など) は確認なしで上書きする。

**問題のパケットの書き出し (`--extract`):** 検出結果 (重要度 High / Warning。無ければ Info) のある会話と、その時間帯の ARP を残す。
検出結果はパケットコメントとファイルのコメントに入るので、Wireshark では `frame.comment contains "pcap-path"` で飛べる。
採取点はインターフェース名になる。時刻は元のまま (時計のずれは補正しない)、並びは補正後の順。**中身 (ペイロード) もそのまま入る。**

**匿名化 (`--anonymize`):** IP、MAC (先頭 3 バイトのベンダー番号は残す)、DNS と TLS のサーバー名、ホスト名、採取点名、`--name` の名前、ファイル名を置き換え、URL、パケットコメント、tshark の詳細を落とす。
同じ /24 は同じサブネットのまま、グローバル IP は 198.18.0.0/15 になる。**時刻、ポート、VLAN、VNI、`--title` に書いた文字は残る。**
対応表 `*.key.txt` は手元に置き、渡さない。`--extract` とは併用できない。

**TCP タブ:** 接続ごとに、網の往復 (クライアント側 / サーバー側)、サーバーの応答時間 (網の時間を引いたもの)、再送、ゼロウィンドウで止まった時間、MSS を出す。
検出するもの: サーバーの応答が遅い (0.5 秒以上)、途中での MSS 書き換え、MTU ブラックホールの疑い (大きいデータだけ何度送っても届かない)。
網の往復は接続の開始 (SYN) が採れているときだけ出る。

**装置の名前:** 図の装置をクリックすると名前を付けられる。右上の「Names」で一括入力、読み込み、保存ができる。
「Save names」のファイルはそのまま `--names` に使え、「Save page with names」は名前入りの HTML を保存する。アップロード画面の名前欄はブラウザが覚える。

**対応範囲:** NSX 専用ではない。普通の Ethernet / IP のキャプチャならどこで採ったものでも使える
(物理 FW、Linux ルータ、VRRP、EVPN / MPLS の網、クラウドの VM など)。

| | 内容 |
|---|---|
| 中まで解く | VLAN / QinQ、GENEVE、VXLAN、VXLAN-GPE、GRE、IPIP / 6in4、MPLS (L3VPN と疑似回線)、PPPoE、IPv4 / IPv6、`tcpdump -i any` の形式、raw IP (tun)、暗号化されていない無線 LAN のデータフレーム |
| ERSPAN (II / III) | ミラーされた元のフレームを解き、**セッションごとに別の採取点**として扱う。コレクタで採った 1 ファイルから複数のポートを重ねられる |
| EVPN | 対称型 IRB のエニーキャスト・ゲートウェイ (全 leaf で同じ MAC) を自動で見つけ、leaf ごとに別の装置として描く。VTEP の IP に `--name 9.9.9.1=leaf1` で名前を付けられる。非対称型 IRB では入口の leaf だけがルーティングするので、1 台として描く |
| NSX | 全ホストで同じ MAC を使う分散ルータ (`02:50:56:56:44:*`) を、ホストごとに分けて描く |
| 中身を見ない | IPsec (ESP)、暗号化された無線 LAN |
| 図に出ない | MAC を変えない機器 (L2 スイッチ、透過型の FW)。トンネルの中を運ぶアンダーレイのルータ (spine など) は、トンネルの線として描く |

**読むときの注意:**

- **「見えなくなった」(disappear / lost) は「次の採取点で見えない」という意味。** 途中で捨てられたのか、採取漏れなのかは区別できない。
  怪しい装置の手前と先の 2 か所で採ると切り分けられる。1 か所だけの採取では、消えた場所は分からない。
- 装置は MAC アドレスで見分ける。インターフェイスごとに MAC が違うルータは、両側で採っていなければ 2 台に見えることがある
  (`--name` で同じ名前を付ければまとまる)。
- 時計のずれは、両方向のパケットの時刻差から推定する。片方向しか無いときは概算になる。
- EVPN で uplink を採っていないときは、ファイル名か `ホスト:採取点=` のホスト名で leaf を見分ける。ホスト名が無いと、採取点ごとに別の leaf とみなす。
- MPLS の区間では、IP の TTL の代わりにラベルの TTL で何台目かを数える。
- LB の裏側の対応付けは、HTTP の要求行と Host、または最初のデータが同じことを手がかりにする。
  **LB で TLS を張り直している通信は対応付けられない。**
- HTML には IP / MAC アドレス、HTTP のパス、DNS の名前、パケットコメントなどが入る (URL の `?` 以降とデータの中身は入れない)。
  外に出す前に中身を確かめること。

## VM に置いて使う (アップロード画面)

`pcap-path.py` 1 ファイルと Python だけで動く (3.7 以上向けに書いてあるが、確認したのは 3.14 だけ)。ブラウザで pcapng を落とすと解析し、図を開くか HTML 1 ファイルとして保存できる。

```bash
python3 pcap-path.py --serve 8080                                   # 自分だけ (127.0.0.1)
python3 pcap-path.py --serve 0.0.0.0:8080 --password-file pw.txt    # ほかの人にも使わせる
```

常駐させるときは `pcappath/pcap-path.service` を使う (手順はファイルの先頭)。

| オプション | 用途 |
|---|---|
| `--password-file FILE` | パスワードを聞く (1 行目がパスワード。ユーザー名は何でもよい) |
| `--max-upload MB` | 1 回の解析で送れる合計 (既定 500) |
| `--keep HOURS` | 結果を消すまでの時間 (既定 24) |
| `--timeout SEC` | 解析の打ち切り (既定 900) |

- 時間帯は画面の「Time range」で指定する。ファイルを選ぶと、ブラウザの中で採取時刻の範囲を読んで表示する (.gz は読めない)。時刻はブラウザのタイムゾーンで扱う。
- 範囲を絞っても、ファイルは全体が送られる (`--max-upload` の上限は変わらない)。
- 正常時との比較 (Run を Good にする)、問題の pcapng、匿名化も画面から選べる。pcapng を頼んだときは、それも結果と同じ期限まで残る。
- 送られたキャプチャは解析が終わるとすぐ消す。結果は期限が来るか、サーバーを止めると消える。
- 結果の URL は推測できない文字列で、**URL を知っている人は開ける** (パスワードを設定していれば、それも要る)。一覧は使った人のブラウザにだけ残る。
- **通信は HTTP のまま。** 信頼できない網を通るなら、nginx などで HTTPS にしてから公開する。
- 解析は来た順に 1 件ずつ行い、待っている人には前に何件あるかを出す。
- メモリは 1 パケットあたり 2〜4.5 KB (実測: 10 万で 0.45 GB、30 万で 0.7〜1 GB、100 万で 2.1 GB)。VM の物理メモリの 3/4 を超えると中断する。目安は 2 コア、8 GB、空きディスク 20 GB。

## コマンドでアップロードする — `pcap-upload.py`

キャプチャをアップロード画面のサーバーに送り、解析が終わるのを待って、検出結果と図の URL を表示する。
これも 1 ファイルで動くので、キャプチャのあるマシンにコピーして使える。

```bash
cp .env.example .env && chmod 600 .env                  # アドレスとパスワードを書き込む
python3 pcap-upload.py capture.pcapng
python3 pcap-upload.py esx1:vmnic1=a.pcapng esx2:vmnic1=b.pcapng --title "Case 1234" --extract --save results/
URL=$(python3 pcap-upload.py -q capture.pcapng)         # URL だけを出す
```

- サーバー自身で `--server http://localhost:PORT` として実行したときは、ほかの PC からも開けるよう、そのマシンのアドレスでリンクを出す。
- この方法で送った結果は、画面の「Earlier results from this browser」には出ない。リンクを控えておく。
- 採取点の指定、`--good`、`--ip`、`--port`、`--from`、`--to`、`--name`、`--title`、`--extract`、`--anonymize` などは `pcap-path.py` と同じ。
- サーバーとパスワードの指定方法は 3 通り。オプション、環境変数、ファイルの順に優先する。

  | | サーバー | パスワード |
  |---|---|---|
  | オプション | `--server URL` | `--password-file FILE`、または `--password PASSWORD` (プロセス一覧から見える) |
  | 環境変数 | `PCAP_PATH_SERVER` | `PCAP_PATH_PASSWORD` |
  | `.env` | `PCAP_PATH_SERVER=...` | `PCAP_PATH_PASSWORD=...` |

  `.env` は今いるフォルダーのものを読む。そこに設定が無く、サーバーの指定も無ければ、`pcap-upload.py` と同じ場所のものを使う。1 つのスクリプトを数人で共有でき、その場合は両方のファイルに読み取り権限が要る。別の場所なら `--env-file FILE`。パスワードがどこにも無く、サーバーが求めるときは入力を促す。
- `--save DIR` は結果のダウンロード、`--open` はブラウザで開く、`--full` は会話ごとの経路も表示する。
- 独自 CA の証明書なら `--cacert FILE` を付ける。別のマシンへ HTTP のまま送るときは警告を出す。
- 送信中に Ctrl-C を押すと、送った分をサーバーから消す。解析中なら解析は続き、URL を表示して終わる。
- 終了コードは、解析が終われば 0 (問題が見つかったかどうかは関係ない)。
- リバースプロキシを置くなら、大きなアップロードを許可する。nginx は `client_max_body_size 500m;` (既定は 1 MB)。

**ソース:** `pcappath/src/` を編集して `python3 pcappath/build.py` で組み立てる。`python3 pcappath/tests/run_tests.py` でテスト。

**実データの作り直し:** `pcap-evidence/linux-lab/` は `pcappath/tests/linux-lab.sh` で採った。Docker の netshoot コンテナ 1 つの中に
名前空間で構成を組み、4〜5 か所で同時に tcpdump する。`routed` (NAT ルータ + L2 スイッチ + ルータ。破棄・MTU 不足・RST・遅延を起こす)、
`evpn` (leaf 2 台 + spine、L3VNI 50001、エニーキャスト GW。leaf2 で VXLAN を 2 秒捨てる)、`mpls` (PE-P-PE の静的ラベル)、
`gre` (GRE トンネル + ERSPAN II / III でコレクタへミラー)、`ipip`。
`control/` は `pcappath/tests/control-lab.sh` で採った。BIRD で BGP / BFD、OpenSSL で TLS の失敗を起こす (引数は `bfd` `hold` `as` `tls`。出力先は `/out` の直下)。

```bash
docker run -d --name pcaplab --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
    -v "$PWD/pcap-evidence/linux-lab:/out" nicolaka/netshoot sleep 3600
docker cp pcappath/tests/linux-lab.sh pcaplab:/lab.sh
for s in routed evpn mpls gre ipip; do docker exec pcaplab /lab.sh $s; done
docker exec pcaplab chown -R 1000:1000 /out; docker rm -f pcaplab
```

ホストのカーネルに veth / vxlan / mpls_router / ip_gre / ipip / sch_netem / act_mirred などのモジュールが読み込まれる (再起動で消える)。

**サンプル (`samples/`):**

| ファイル | 内容 |
|---|---|
| `synthetic-fw-drop.html` | 合成データ。FW の中でパケットが消える例 |
| `linux-routed.html` | Linux ラボ。SNAT、r2 の中での破棄、MTU 不足、RST、60 ms の遅延 (5 か所で同時に採取) |
| `linux-evpn.html` | Linux ラボ。EVPN 対称型 IRB。leaf1 → VXLAN → leaf2 と、leaf2 での VXLAN の破棄 |
| `linux-mpls.html` | Linux ラボ。PE1 → P → PE2 とラベルの付け替え (100→101、200→201) |
| `linux-bgp-bfd.html` | Linux ラボ。片方向の破棄で BFD が切れ、BGP も切れて復旧するまで |
| `linux-tls.html` | Linux ラボ。TLS の失敗 6 通り (CA、版、クライアント証明書、切断、無応答) |
| `linux-erspan.html` | Linux ラボ。ERSPAN のコレクタ 1 か所で採ったファイルを、ミラー元の 2 ポートに分けて重ねたもの |
