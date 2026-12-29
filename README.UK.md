[![deps.dev](https://img.shields.io/badge/deps.dev-insights-4c8dbc)](https://deps.dev/go/github.com%2Fgoloop%2Fseal) [![Go Reference](https://pkg.go.dev/badge/github.com/goloop/seal.svg)](https://pkg.go.dev/github.com/goloop/seal) [![License](https://img.shields.io/badge/license-MIT-brightgreen?style=flat)](https://github.com/goloop/seal/blob/v1/LICENSE) [![Stay with Ukraine](https://img.shields.io/static/v1?label=Stay%20with&message=Ukraine%20♥&color=ffD700&labelColor=0057B8&style=flat)](https://u24.gov.ua/)

# seal

`seal` шифрує невеликі значення, які мусить зберігати база даних, - ключі
провайдерів, токени доступу, приватні нотатки, - щоб копія бази чи резервна
копія сама по собі їх не розкривала. Значення запечатуються AES-256-GCM
набором іменованих ключів, що живе поза базою, а ключі змінюються без простою.

**Нуль залежностей**: лише стандартна бібліотека.

## Можливості

- **Автентифіковане шифрування** - AES-256-GCM з випадковим nonce для кожного
  значення; змінене значення ніколи не відкриється.
- **Прив'язка до місця** - кожне значення запечатане для контексту, як-от
  `users.note`, тож скопійоване в інше поле воно не відкриється.
- **Ротація ключів** - перший ключ запечатує, кожен відкриває; `NeedsReseal`
  знаходить значення під старим ключем.
- **Текстовий формат** - `seal1:<id ключа>:<base64url>` вміщається в текстовий
  стовпець; id ключа й версія теж автентифіковані.
- **Ключі не витікають** - помилки називають записи за номером, а друк набору
  показує лише id ключів.
- **Командний рядок** - `seal keygen <id>` друкує новий запис ключа.

## Встановлення

```shell
go get github.com/goloop/seal
go install github.com/goloop/seal/cmd/seal@latest   # за бажанням
```

Потрібен Go 1.24 або новіший.

## Швидкий старт

```shell
$ seal keygen k1
k1:qD3m...=
```

```go
ring, err := seal.Parse(os.Getenv("DATA_KEYS"))
if err != nil {
	log.Fatal(err) // відсутній чи зіпсований ключ зупиняє старт
}

sealed, err := ring.Seal([]byte("users.note"), []byte(note))
if err != nil {
	return err
}
// збережіть sealed ("seal1:k1:...") у текстовому стовпці

plain, err := ring.Open([]byte("users.note"), sealed)
if err != nil {
	return err
}
```

## Контексти

Контекст називає місце, де живе значення, і його треба передати знову, щоб
відкрити значення. Він не зберігається. Назва поля не дає значенням переходити
між полями; додайте сталий id рядка чи власника, щоб вони не переходили й між
рядками:

```go
ctx := []byte("providers.api_key\x00" + accountID)
```

## Ротація ключів

```text
DATA_KEYS="k1:..."          # k1 запечатує й відкриває
DATA_KEYS="k1:...,k2:..."   # спершу розгорніть скрізь: кожен процес відкриває k2
DATA_KEYS="k2:...,k1:..."   # тепер k2 запечатує, обидва відкривають; перезапечатайте старі
DATA_KEYS="k2:..."          # коли k1 більше ніде не вжито
```

```go
need, err := ring.NeedsReseal(stored)
if err != nil || !need {
	return err
}
plain, err := ring.Open(ctx, stored)
if err != nil {
	return err
}
fresh, err := ring.Seal(ctx, plain)
if err != nil {
	return err
}
// запишіть fresh, лише якщо рядок досі містить stored
```

## Межі

`seal` запечатує й відкриває значення. Звідки беруться ключі, що означає
порожнє поле і як переписувати рядки під час ротації - вирішує застосунок. Це
не сховище секретів і не інструмент шифрування файлів.

## Документація

- Довідник англійською: [DOC.md](DOC.md)
- Довідник українською: [DOC.UK.md](DOC.UK.md)

## Ліцензія

MIT - див. [LICENSE](LICENSE).

## Реліз v1.0.1

Специфікація ключів із кінцевим переводом рядка приймається, запечатані значення перевіряються швидше.
