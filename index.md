---
layout: default
title: Ethernaut Impersonator 解題紀錄
---

# Ethernaut Impersonator 解題紀錄

> OpenZeppelin Ethernaut · Impersonator · 題目連結：[Ethernaut](https://ethernaut.openzeppelin.com/)

SlockDotIt 的 ECLocker 把 IoT 門鎖和智能合約結合，用 ECDSA 簽章來做授權。每把鎖有一個 `controller`，只有它能開鎖或移交控制權。破關目標是：**讓任何人都能打開這把鎖。** 考點是 ECDSA 的簽章延展性（signature malleability）。

---

## 1. 題目說明（ECLocker 關鍵邏輯）

```solidity
// 核心驗證：還原簽章者，要求等於 controller，並記錄簽章避免重複使用
function _isValidSignature(uint8 v, bytes32 r, bytes32 s) internal returns (address) {
    address signer = ecrecover(msgHash, v, r, s);
    require(signer == controller, InvalidController());

    bytes32 signatureHash = keccak256(abi.encode([uint256(r), uint256(s), uint256(v)]));
    require(!usedSignatures[signatureHash], SignatureAlreadyUsed());
    usedSignatures[signatureHash] = true;

    return signer;
}

// 通過驗證後，就能把 controller 換成任意地址
function changeController(uint8 v, bytes32 r, bytes32 s, address newController) external {
    _isValidSignature(v, r, s);
    controller = newController;
    emit ControllerChanged(newController, block.timestamp);
}

// 開鎖同樣要通過驗證
function open(uint8 v, bytes32 r, bytes32 s) external {
    address signer = _isValidSignature(v, r, s);
    emit Open(signer, address(this));
}
```

鎖部署時，建構子會用一個初始簽章還原出第一任 `controller`，並把那個簽章標記為已使用。

---

## 2. 預備知識

### ECDSA 簽章與 ecrecover

一個 ECDSA 簽章由三個值組成：`(r, s, v)`。`ecrecover(訊息hash, v, r, s)` 能從「訊息 + 簽章」反推出簽署者的地址。其中 `v` 是「還原識別碼」，在以太坊裡只會是 **27 或 28**——因為從 `(r, s)` 反推地址時數學上會對應到兩個候選點，`v` 用來指定取哪一個。

### 簽章延展性（signature malleability）

這是 ECDSA 的一個數學特性：對一個有效的簽章 `(r, s, v)`，另一個簽章 **`(r, n − s, v′)`** 會還原出**同一個地址**。其中：

- `r`：**不變**
- `s` → `n − s`：變了
- `v`：27 和 28 **對調**

`n` 是 secp256k1 曲線的階：

```
十六進位：0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
十進位：  115792089237316195423570985008687907852837564279074904382605163141518161494337
```

也就是說，同一把私鑰的同一個簽名，存在**兩種合法寫法**，三個值裡只有兩個不同（`s` 和 `v`），但它們還原出來的簽署者完全一樣。

---

## 3. 代碼解說

- `_isValidSignature` 做兩件事：用 `ecrecover` 確認簽章者等於 `controller`；再用 `usedSignatures` 檢查「這個簽章用過了沒」，防止同一個簽章被重放（replay）。
- `changeController` 只要通過上面的驗證，就把 `controller` 換成指定地址。
- 鎖部署時，初始簽章已被標記為已使用，所以不能直接重放它。

---

## 4. 漏洞分析

`usedSignatures` 的防重放機制用錯了 key：**它拿「原始 `(r, s, v)` 三元組的 hash」當 key，而不是用簽署者或訊息當 key。**

於是：

- 原始簽章 `(r, s, 27)` 在部署時已被標記為 used，直接重放會被擋。
- 但延展性變體 `(r, n − s, 28)` 還原出**同一個 controller**（通過 `ecrecover` 驗證），三元組卻不同、hash 也不同，**不在 `usedSignatures` 裡**，防重放形同虛設。

攻擊者因此能用這個「合法但沒被記錄過」的變體，通過驗證並呼叫 `changeController`。

---

## 5. 解題思路

### 重放（replay）與它造成的問題

重放是指把一個本來有效、已經用過的簽章，再拿去送一次，讓某個動作被重複執行——像一張沒作廢機制的支票被重複兌現。簽章是「某人授權做某事」的證明，若能重複使用，任何拿到它的人就能冒用 controller 的身分反覆操作。`usedSignatures` 正是為了防這件事。

### 同一個簽名的兩種寫法

利用延展性，同一個 controller 的同一個簽名有兩種合法寫法：原始的 `(r, s, 27)` 和變體 `(r, n − s, 28)`。兩者 `ecrecover` 出來是**同一個人**，但三元組不同。關鍵落差在於：

- 原始那個部署時已被標記 used，**直接重放會被擋**。
- 變體三元組不同、hash 不同，**不在已用清單裡，驗證會過**。

因為兩種寫法對應同一個 controller，變體一樣能通過 `ecrecover == controller` 的檢查——於是我就能用它呼叫 `changeController`。

### 為什麼把 controller 改成 address(0)

破關目標是「**讓任何人都能開**」，不只是我自己能開。`ecrecover` 在收到**無效簽章**時會回傳 `address(0)`。所以只要把 controller 改成 `address(0)`，之後任何人隨便給一個無效簽章，`ecrecover` 回傳 0，剛好等於 controller，驗證就過了——於是人人都能開鎖。若只改成自己的地址，就只有自己能開，不符合破關條件。

### 完整邏輯鏈

controller 的簽章有兩種合法寫法，兩種還原出同一個人。原始那個部署時已被標記用過，直接重放會被 `usedSignatures` 擋；但延展性變體 `(r, n − s, 28)` 三元組不同、hash 不同，不在已用清單裡，於是通過驗證。通過後就能呼叫 `changeController` 把 controller 改成 `address(0)`，之後任何人（無效簽章還原出 0）都能開鎖。

---

## 6. 解題方法

**Step 1：拿到鎖地址與原始簽章**

```javascript
await contract.lockers(0)

const evs = await contract.queryFilter(contract.filters.NewLock())
console.log(evs[0].args.signature)   // 65 bytes = r(32) + s(32) + v(1)
```

**Step 2：拆出 r / s / v，算出變體**

把 65 bytes 的簽章拆成：`r` = 前 32 bytes、`s` = 中間 32 bytes、`v` = 最後 1 byte（27 或 28）。接著：

- `s′ = n − s`（n 為上面的 secp256k1 階）
- `v′`：若原本是 27 就改 28，反之改 27

**Step 3：用變體把 controller 改成 address(0)**

對那把 ECLocker 呼叫：

```
changeController(v′, r, s′, 0x0000000000000000000000000000000000000000)
```

這個變體通過 `ecrecover == controller`、又不在 `usedSignatures` 裡，所以驗證過關，controller 被設為 `address(0)`。

**驗證**：之後任何人給無效簽章呼叫 `open(...)` 都會成功（因為 controller 是 0）。達成「人人能開」的條件後，按 **Submit instance** 破關。

> **對照本課程其他漏洞：** 這關的本質是攻擊者不需要私鑰，只靠「簽章延展性 + 防重放用錯 key」就冒用了 controller 的授權——屬於「攻擊轉向私鑰與簽章」這一類。
