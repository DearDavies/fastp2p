# Android 离线回归

在仓库根目录运行 `python3 -B android/tests/check_app_log.py`，验证日志批写、清空、轮转和 UTF-8 尾部读取。该测试需要 JDK 11 或更高版本。

## 实机测试

使用临时构建目录和全新的本地测试网关，避免覆盖手机上的正式应用。网关需要支持在查询回复里回传 `peerNode` 和 `lookupId`。

1. 在临时目录生成仅用于本次测试的 CA 和服务端证书。网关仓库的 `scripts/tls/generate-cert.sh` 支持传入证书目录及 `localhost 127.0.0.1 ::1`。让网关仅绑定回环地址，使用新的 SQLite 库，设置测试用 `FASTP2P_TOKEN=9876543210987654`、随机管理密码、`--port 29183 --apiport 29443 --httpport 0`。
2. 在客户端临时副本的 `android/app/build.gradle` 中向 `buildTypes` 添加 `debug { applicationIdSuffix '.tuning' }`。将测试 CA 的公开证书复制为 `android/app/src/androidTest/assets/fixture-ca.crt`。私钥留在电脑的临时证书目录。
3. 使用项目的 Android 工具链和原生依赖编译 `:app:assembleDebug :app:assembleDebugAndroidTest`，安装这两个临时 APK。指定同一台测试设备运行下列命令。使用 `--no-rebind` 可以避免覆盖其他会话的映射。

```sh
adb reverse --no-rebind tcp:29183 tcp:29183
adb reverse --no-rebind tcp:27180 tcp:27180
adb reverse --no-rebind tcp:27181 tcp:27181
adb shell am instrument -w -r -e offlineRecovery true \
    top.fastp2p.cclient.tuning.test/top.fastp2p.cclient.LiveInstrumentation
```

如果系统拦截测试进程从后台启动界面，等待测试进程完成准备后，在另一终端执行 `adb shell am start -n top.fastp2p.cclient.tuning/top.fastp2p.cclient.InstallActivity`。

测试先使用不可解析的域名，再将测试配置指向回环地址，验证服务保持运行并自动恢复。4 个离线节点在首次建链后各记录一次离线错误，后续两轮重试只查询在线状态。预期得到 `offline_errors=4` 和 `success=true`。ADB 只转发 TCP，真实 UDP 穿透和 Wi-Fi/蜂窝网络切换需要另外验证。

测试结束后，逐个用 `adb reverse --remove tcp:端口号` 移除本次添加的映射，卸载本次创建的两个测试包并关闭本地网关。
