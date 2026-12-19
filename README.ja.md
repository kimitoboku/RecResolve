[English](README.md) | [日本語](README.ja.md)

# RecResolve

DNS の反復検索がどのように行われるかを見るためのツールです。
QNAME minimisation の動作確認や、NS サーバごとに異なる応答が返る場合、
参照された NS のホスト名が解決できない場合（dangling NS）、タイムアウトなど、
名前解決に失敗する原因の調査に使えます。

## ビルドとテスト

```text
$ make            # RecResolve をビルド
$ make build      # 同上
$ make test       # テストを実行
$ make test-race  # race detector 付きでテストを実行
$ make check      # gofmt, go vet, go test をまとめて実行
$ make clean      # ビルド成果物を削除
```

直接 Go を使う場合:

```text
$ go build
$ go test ./...
```

## 使い方

```text
$ ./RecResolve

NAME:
   RecResolve - It is a tool to see Iterative Search of the DNS is how to.

USAGE:
   RecResolve [global options] command [command options] [arguments...]

VERSION:
   0.1.0

COMMANDS:
   rec, r                                                   Iterative Search and print a tree
   norec, n                                                 No Iterative Search
   qmin, qm, qname, qname-minimisation, qname-minimization  Resolve a name using QNAME minimisation and print a tree
   help, h                                                  Shows a list of commands or help for one command

GLOBAL OPTIONS:
   --root value                        Root DNS Server's IP address (default: "202.12.27.33")
   --debug                             Debug Option for Developer [$false]
   --fool                              Believe something like flue record [$false]
   --qname-minimisation, --qmin, --qm  Use QNAME minimisation [$false]
   --all-ns, --allns, --all            Query every encountered NS server and print a tree [$false]
   --help, -h                          show help
   --version, -v                       print the version
```

### ツリー表示

`rec` と `qmin` は同じツリー表示と結果サマリを使います。
`--qmin` と `--all-ns` は独立したオプションです。

- `--qmin`: QNAME minimisation を使って問い合わせる
- `--all-ns`: root から遭遇する全ての NS サーバに問い合わせる

```text
# QNAME minimisation + 全 NS サーバ
$ ./RecResolve rec --qmin --all-ns www.example.com
$ ./RecResolve qmin --all-ns www.example.com
$ ./RecResolve --qmin --all-ns www.example.com

# 通常のフル QNAME 反復検索 + 全 NS サーバ
$ ./RecResolve rec --all-ns www.example.com
$ ./RecResolve --all-ns www.example.com

# QNAME minimisation で単一の NS サーバのみ問い合わせる
$ ./RecResolve rec --qmin www.example.com
$ ./RecResolve qmin www.example.com
```

出力例:

```text
$ ./RecResolve rec www.example.com
Iterative resolution tree for www.example.com. (A, single NS)
.
└── Query www.example.com. A @ . (1 NS)
    └── root(202.12.27.33): DELEGATION -> com. (13 NS)
        └── Query www.example.com. A @ com. (1 of 13 NS)
            └── d.gtld-servers.net. (192.31.80.30): DELEGATION -> example.com. (2 NS)
                └── Query www.example.com. A @ example.com. (1 of 2 NS)
                    └── hera.ns.cloudflare.com. (108.162.192.162): ANSWER -> 104.20.23.154, 172.66.147.243
                        └── Result: OK: RESOLVED - 104.20.23.154, 172.66.147.243

Result patterns:
  [OK] RESOLVED (1)
         - www.example.com. A -> 104.20.23.154, 172.66.147.243

Overall: OK - resolved successfully
```

`--all-ns` では、各 NS サーバの応答とその NS サーバから続く問い合わせ経路が、
それぞれの NS サーバの下にツリー状に表示されます。
同じ応答を返した NS サーバは 1 つの枝にまとめ、
`[same response: N NS]` のマーカーで同じ応答を共有したことが分かるように表示します。
異なる応答を返した NS サーバは別々の枝として表示され、
inconsistent NS responses として記録されます。

QNAME minimisation の問い合わせが失敗した場合は、フォールバックして探索を続けます。

- 単一 NS モードでは、同じ参照の別 NS サーバを試します。
- それでも失敗する場合は、ラベルを 1 つ多く公開したより省略の少ない問い合わせを
  同じゾーンに対して再試行します。
- 失敗した元の経路とフォールバック後の経路はどちらも結果パターンに記録されます。

## Result patterns

出力の末尾には、観測されたパターンと総合的な判定が表示されます。

```text
Result patterns:
  [FAIL] INCONSISTENT_NS_RESPONSES (1)
         - query lb.hlb.com.my. NS at hlb.com.my.: 2 different responses among 4 NS servers
  [FAIL] UNRESOLVABLE_NS (1)
         - query www.lb.hlb.com.my. A at lb.hlb.com.my.: lc1.hlb.com.my. (NXDOMAIN: lc1.hlb.com.my.)
  [FAIL] NS_TIMEOUT (1)
         - query lb.hlb.com.my. NS at hlb.com.my.: TIMEOUT from ...
  [WARN] QMIN_FALLBACK (1)
         - query lb.hlb.com.my. NS at hlb.com.my. failed; falling back to less-minimised query www.lb.hlb.com.my. A
  [OK] RESOLVED (1)
         - www.good.test. A -> 192.0.2.10

Overall: FAIL - mixed success/failure paths (1 success, 1 failure); this name can fail depending on NS server responses
```

主なパターン:

- `RESOLVED`: 問い合わせに成功した経路
- `INCONSISTENT_NS_RESPONSES`: 同じ問い合わせに対して NS サーバごとに異なる応答を返した
- `QMIN_FALLBACK`: 問い合わせの失敗後、別の NS サーバまたはより省略の少ない問い合わせへフォールバックして探索を続けた
- `UNRESOLVABLE_NS`: 参照された NS のホスト名が解決できなかった
- `NS_TIMEOUT` / `NS_SERVFAIL` / `NS_REFUSED` / `NS_ERROR`: NS サーバが応答しなかった、またはエラーを返した
- `NXDOMAIN` / `NODATA`: 権威サーバがその名前を持たない、または要求したタイプのデータを持たないと応答した
- `CNAME_LOOP` / `RESOLUTION_LOOP`: CNAME や参照が循環した
- そのほかの失敗パターンとして `UNEXPECTED_CNAME_ON_NS_QUERY`, `NO_NS_SERVERS`, `DEPTH_LIMIT`, `TRUNCATED` があります
