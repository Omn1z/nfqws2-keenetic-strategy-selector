import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { Switch } from "@/components/ui/Switch";
import { confirmDialog } from "@/components/ui/Confirm";
import { toast } from "@/components/ui/Toast";

type State = { enabled: boolean; available: boolean; pending: boolean; modified: boolean; source: string; revision: string; snapshot: string; timestamp_fixes: number };

export function StandardStrategies({ disabled, restart, canRestart }: { disabled: boolean; restart: () => Promise<void>; canRestart: boolean }) {
  const [state, setState] = useState<State | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const load = async () => {
    try { setState(await api<State>("GET", "/api/nfqws2/standard-strategies")); setError(""); }
    catch (e) { setError((e as Error).message); }
  };
  useEffect(() => {
    void load();
    const changed = () => { void load(); };
    window.addEventListener("nfqws2-files-changed", changed);
    return () => window.removeEventListener("nfqws2-files-changed", changed);
  }, []);
  const apply = async (enabled: boolean) => {
    if (!state || busy || disabled) return;
    if (enabled && !await confirmDialog({ title: "Применить стандартные стратегии NFQWS2?", body: "Базовые стратегии HTTP(S), QUIC и UDP будут перенесены из нового шаблона пакета. Настройки роутера, списки, пользовательские профили и сервисы сохранятся; порты будут объединены. Перед заменой создаётся архив для отката и выполняется проверка движком. Автоперенос будет включён и для обновлений вне панели. Работающая служба перезапустится после проверки нового шаблона.", confirmLabel: "Применить" })) return;
    setBusy(true);
    try {
      setState(await api<State>("POST", "/api/nfqws2/standard-strategies", { enabled, revision: state.revision }, { timeoutMs: 60000 }));
      setError("");
      window.dispatchEvent(new CustomEvent("nfqws2-files-changed", { detail: { source: "standard" } }));
      toast(enabled ? "Стандартные стратегии сохранены; автоперенос включён" : "Автоперенос выключен", "ok");
      if (enabled && canRestart && await confirmDialog({ title: "Перезапустить службу NFQWS2?", body: "Применить стандартные стратегии. Обход DPI ненадолго прервётся.", confirmLabel: "Перезапустить", cancelLabel: "Позже" })) await restart();
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  };
  return <Card title="Стандартные стратегии пакета" sub="автоматический перенос при обновлении NFQWS2">
    <p className="text-xs text-muted">Переносит базовые стратегии из nfqws2.conf-opkg или nfqws2.conf.apk-new с сохранением настроек роутера и правил сервисов. Перед каждым переносом создаётся снимок в «Архивах стратегий» и выполняется проверка движком.</p>
    {state && <div className="mt-3 flex flex-wrap items-center gap-3">
      <Button disabled={disabled || busy || !state.available} onClick={() => { void apply(true); }}>{busy ? "Проверка и сохранение…" : state.enabled ? "Применить стандартные стратегии" : "Перейти на стандартные стратегии"}</Button>
      <Switch label="Автоперенос новых стандартных стратегий" checked={state.enabled} disabled={disabled || busy || !state.enabled && !state.available} onChange={(on) => { void apply(on); }} />
    </div>}
    {state?.source && <p className="mt-2 text-xs text-muted">Шаблон: {state.source}</p>}
    {!!state?.timestamp_fixes && <p className="mt-2 text-xs text-muted">Добавлена защита {state.timestamp_fixes} fake-пакетов для соединений без TCP Timestamp, включая Windows. Это предотвращает обрыв TLS при использовании новых стандартных стратегий.</p>}
    {state && !state.available && <p className="mt-2 text-xs text-muted">Новый шаблон пакета не найден. Он появляется после обновления NFQWS2, когда текущий конфиг отличается от стандартного.</p>}
    {state?.enabled && <p className="mt-2 text-xs text-muted">Новые шаблоны применяются после обновления пакета и перед запуском службы. Обновления вне панели подхватываются автоматически для работающего NFQWS2 после завершения opkg/apk и двух проверок с интервалом 30 секунд. Выключение автопереноса сохраняет текущие стратегии.</p>}
    {state?.modified && <p className="mt-2 text-xs text-warn" role="status">Базовые стратегии или порты изменены вручную. Автоперенос приостановлен. Для возобновления повторно примените стандартные стратегии или выключите автоперенос.</p>}
    {state?.pending && !state.modified && <p className="mt-2 text-xs text-muted">Обнаружен новый шаблон. Работающая служба подхватит его автоматически после проверки; для выключенной службы перенос выполнится при запуске через панель.</p>}
    {disabled && <p className="mt-2 text-xs text-muted">Сначала сохраните или отмените правки конфига.</p>}
    {error && <div className="mt-2 text-xs text-warn" role="alert">{error}<Button mini variant="ghost" disabled={busy} onClick={() => { void load(); }}>Обновить состояние</Button></div>}
  </Card>;
}
