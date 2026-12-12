; SiphonGe Windows 安装器（Inno Setup 6）
;
; 编译（由 build\build-all.ps1 调用，也可手动）：
;   ISCC.exe /DStageDir=D:\...\dist\release\SiphonGe /DOutDir=D:\...\dist\release\installer build\SiphonGe.iss
;
; 设计取舍：
;   - 装到 %ProgramFiles%\SiphonGe（需要管理员）：服务是 LocalSystem，程序目录不该让普通用户可写；
;   - 用户配置/状态/日志一律在 %ProgramData%\SiphonGe，卸载默认保留（订阅与节点是用户的资产）；
;   - 服务注册为 delayed-auto + 崩溃退避：开机不抢系统代理，崩了 5s/10s/30s 三次拉起；
;   - 卸载顺序：停服 → 还原自己设置过的系统代理 → 确认 TUN 已关 → 再删服务与目录。

#ifndef StageDir
  #define StageDir "..\dist\release\SiphonGe"
#endif
#ifndef OutDir
  #define OutDir "..\dist\release\installer"
#endif

#define MyAppName "SiphonGe"
#define MyAppVersion "0.2.0"
#define MyAppPublisher "HagimeLab"
#define MyAppExeName "siphonge-shell.exe"
#define SvcName "SiphonGe"

[Setup]
AppId={{8F3C1A54-6E27-4E9B-9E4C-2B7D51C0A9D1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir={#OutDir}
OutputBaseFilename=SiphonGe-Setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
CloseApplications=yes
RestartApplications=no
UninstallDisplayName={#MyAppName}
; 安装器不强制关掉正在运行的 shell：它只是 UI，文件被占用时 Inno 会提示

[Languages]
Name: "chinese"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："; Flags: unchecked
Name: "startup"; Description: "随 Windows 启动（最小化到托盘）"; GroupDescription: "附加任务："; Flags: unchecked

[InstallDelete]
; 旧版把 WebView2 用户数据目录建在了 exe 同级（Program Files 下，普通用户不可写），
; 那个目录会让新版本也读不了数据。升级时先清掉。
Type: filesandordirs; Name: "{app}\bin\siphonge-shell.exe.WebView2"

[Files]
; 发布目录由 build-all.ps1 生成并校验过，这里只做搬运。
; config.yaml 单独处理：装成 config.template.yaml，真正的 config.yaml 由 [Code] 决定
; —— 已有配置绝不覆盖（升级不丢订阅），没有时才从保留副本或模板生成。
Source: "{#StageDir}\*"; DestDir: "{app}"; Excludes: "bin\config.yaml"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\bin\config.yaml"; DestDir: "{app}\bin"; DestName: "config.template.yaml"; Flags: ignoreversion

[Dirs]
; 根目录与 state\、config\ 保持默认 ACL：SYSTEM / Administrators 全权，Users 只读。
; 这几处一旦对 Users 放开写，任何低权限进程都能篡改 tun.state、sysproxy 快照、
; last-good.yaml 与 config.yaml —— 等于把"服务以 LocalSystem 跑"的边界白送出去。
Name: "{commonappdata}\{#MyAppName}"
Name: "{commonappdata}\{#MyAppName}\state"
Name: "{commonappdata}\{#MyAppName}\config"
; 只有非提权宿主确实需要写的位置才放开：候选配置、订阅记录、日志
Name: "{commonappdata}\{#MyAppName}\candidates"; Permissions: users-modify
Name: "{commonappdata}\{#MyAppName}\subscriptions"; Permissions: users-modify
Name: "{commonappdata}\{#MyAppName}\logs"; Permissions: users-modify

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\bin\{#MyAppExeName}"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\bin\{#MyAppExeName}"; Tasks: desktopicon

[Run]
; 0) 先卸旧注册：svc -install 遇到同名服务会直接报"服务已存在"（实机踩到过），
;    覆盖安装必须先让它退出。没有旧服务时这一步返回非零，Inno 不检查退出码，继续往下。
Filename: "{app}\bin\siphonge-svc.exe"; Parameters: "-uninstall"; \
  Flags: runhidden waituntilterminated
; 1) 注册服务（不启动）：参数与 build\install-service.ps1 完全一致，避免两套口径
Filename: "{app}\bin\siphonge-svc.exe"; \
  Parameters: "-install -f ""{app}\bin\config.yaml"" -mixed 17890 -api 127.0.0.1:19190 -exe ""{app}\bin\siphonge-core.exe"" -state-dir ""{commonappdata}\{#MyAppName}\state"" -tun-state ""{commonappdata}\{#MyAppName}\state\tun.state"" -ipc ""\\.\pipe\SiphonGe\Control"""; \
  Flags: runhidden waituntilterminated
; 2) 延迟自启 + 崩溃退避（先 5s，再 10s，再 30s，之后每 24h 重置计数）
Filename: "{cmd}"; Parameters: "/c sc.exe config {#SvcName} start= delayed-auto"; Flags: runhidden waituntilterminated
Filename: "{cmd}"; Parameters: "/c sc.exe failure {#SvcName} reset= 86400 actions= restart/5000/restart/10000/restart/30000"; Flags: runhidden waituntilterminated
; 3) 打开界面（装完立刻能用；--minimized 只在任务里勾了开机自启时用不上）
Filename: "{app}\bin\{#MyAppExeName}"; Description: "启动 {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; 顺序很重要：先让 svc 自己收尾（还原系统代理、关 TUN），再删服务和文件。
; siphonge-svc.exe -cleanup 之后 -uninstall 会停服并确认 tun.state=false。
Filename: "{app}\bin\siphonge-svc.exe"; Parameters: "-cleanup"; Flags: runhidden waituntilterminated; RunOnceId: "SgCleanup"
Filename: "{app}\bin\siphonge-svc.exe"; Parameters: "-uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "SgUninstall"
Filename: "{cmd}"; Parameters: "/c sc.exe stop {#SvcName}"; Flags: runhidden waituntilterminated; RunOnceId: "SgStop"

[UninstallDelete]
; 只删程序目录；%ProgramData%\SiphonGe 默认保留（用户的订阅/配置在里面）
Type: filesandordirs; Name: "{app}"

[Registry]
; 勾了"随 Windows 启动"就写 HKCU Run；没勾就清掉（避免旧版本残留）
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
  ValueName: "SiphonGe"; ValueData: """{app}\bin\{#MyAppExeName}"" --minimized"; \
  Flags: uninsdeletevalue; Tasks: startup
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; \
  ValueName: "SiphonGe"; Flags: deletevalue; Tasks: not startup

[Code]
const
  WebView2Key = 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  WebView2Key64 = 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function WebView2Installed(): Boolean;
var
  v: String;
begin
  { 机器级（64/32 两处都查）与用户级都要看：Edge 常常是用户级安装 }
  Result :=
    RegQueryStringValue(HKLM, WebView2Key, 'pv', v) and (v <> '') and (v <> '0.0.0.0') or
    RegQueryStringValue(HKLM, WebView2Key64, 'pv', v) and (v <> '') and (v <> '0.0.0.0') or
    RegQueryStringValue(HKCU, WebView2Key, 'pv', v) and (v <> '') and (v <> '0.0.0.0');
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if not WebView2Installed() then
  begin
    if MsgBox('未检测到 Microsoft Edge WebView2 Runtime。' + #13#10 + #13#10 +
              'SiphonGe 的界面基于 WebView2，缺少它启动会直接退出。' + #13#10 +
              '可以继续安装，但请随后从 https://go.microsoft.com/fwlink/p/?LinkId=2124703 安装运行时。' + #13#10 + #13#10 +
              '现在继续安装吗？', mbConfirmation, MB_YESNO) = IDNO then
      Result := False;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  rc: Integer;
  svc: String;
begin
  { 覆盖安装必须先停掉服务和内核：siphonge-core.exe 正在跑时，
    CopyFile 会在 "DeleteFile: 文件正在使用" 上失败，整包回滚。
    走 svc -uninstall 而不是 taskkill，是因为它会把系统代理/TUN 收干净。 }
  Result := '';
  NeedsRestart := False;
  svc := ExpandConstant('{app}\bin\siphonge-svc.exe');
  if FileExists(svc) then
  begin
    Exec(svc, '-uninstall', '', SW_HIDE, ewWaitUntilTerminated, rc);
  end;
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop SiphonGe', '', SW_HIDE,
       ewWaitUntilTerminated, rc);
  { 服务退了内核一般会跟着退（-uninstall 里已先收代理/TUN）。
    给 2 秒，还在就直接杀，否则 CopyFile 会被"文件正在使用"挡住。 }
  Sleep(2000);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM siphonge-core.exe', '',
       SW_HIDE, ewWaitUntilTerminated, rc);
  Sleep(400);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  cfg, kept, tpl: String;
begin
  if CurStep = ssPostInstall then
  begin
    { 目录 ACL 用 Inno 的 Permissions 已经设过；这里只确保宿主首次启动就能写的子目录存在
      （state\ 由 svc 以 LocalSystem 自己建，不在这里预建可写） }
    ForceDirectories(ExpandConstant('{commonappdata}\SiphonGe\candidates'));
    ForceDirectories(ExpandConstant('{commonappdata}\SiphonGe\subscriptions'));
    ForceDirectories(ExpandConstant('{commonappdata}\SiphonGe\logs'));

    { 活动配置的取舍：已有就不动（覆盖安装不丢订阅）；
      没有就先找卸载时保留的副本，最后才用模板 }
    cfg  := ExpandConstant('{app}\bin\config.yaml');
    kept := ExpandConstant('{commonappdata}\SiphonGe\config\config.yaml');
    tpl  := ExpandConstant('{app}\bin\config.template.yaml');
    if not FileExists(cfg) then
    begin
      if FileExists(kept) then
      begin
        if not CopyFile(kept, cfg, False) then
          MsgBox('无法恢复上次保留的配置（' + kept + ' → ' + cfg + '），将从模板开始。', mbInformation, MB_OK);
      end
      else if FileExists(tpl) then
        CopyFile(tpl, cfg, False);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  cfg, kept: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    { 卸载会删整个程序目录，先把用户的活动配置备份到 ProgramData，
      下次重装由 ssPostInstall 还原 —— 订阅和节点不该因为一次卸载就没了 }
    cfg  := ExpandConstant('{app}\bin\config.yaml');
    kept := ExpandConstant('{commonappdata}\SiphonGe\config\config.yaml');
    if FileExists(cfg) then
    begin
      ForceDirectories(ExpandConstant('{commonappdata}\SiphonGe\config'));
      CopyFile(cfg, kept, False);
    end;
  end;

  if CurUninstallStep = usPostUninstall then
  begin
    { 删掉服务后如果 %ProgramData% 里还有 tun.state=true，说明 svc 没成功收尾，
      这时提示用户手动跑一次 rescue-network.ps1，而不是默默留一个"网卡还在"的状态 }
    if FileExists(ExpandConstant('{commonappdata}\SiphonGe\state\tun.state')) then
      MsgBox('检测到 TUN 状态文件仍在。若卸载后无法上网，请以管理员运行安装目录里的 build\rescue-network.ps1 清理残留。',
             mbInformation, MB_OK);
  end;
end;
