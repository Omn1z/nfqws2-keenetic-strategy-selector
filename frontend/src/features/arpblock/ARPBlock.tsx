import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Field, Select } from "@/components/ui/form";
import { Modal } from "@/components/ui/Modal";
import { Switch } from "@/components/ui/Switch";
import { toast } from "@/components/ui/Toast";
import { canApplyARPBlockIsolation, editARPBlockIsolation, emptyARPBlockEditor, receiveARPBlockView } from "./state";
import type { ARPBlockView } from "./types";

const errorMessage = (error: unknown) => error instanceof Error ? error.message : "Не удалось получить ответ роутера";

export default function ARPFilter() {
  const [editor, setEditor] = useState(emptyARPBlockEditor);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [needsRefresh, setNeedsRefresh] = useState(false);
  const reading = useRef<AbortController | null>(null);
  const writing = useRef<AbortController | null>(null);

  const refresh = useCallback(async () => {
    reading.current?.abort();
    const controller = new AbortController();
    reading.current = controller;
    setLoading(true);
    setError("");
    try {
      const view = await api<ARPBlockView>("GET", "/api/arp/filter", undefined, { signal: controller.signal, timeoutMs: 25_000 });
      if (reading.current !== controller || controller.signal.aborted) return;
      setEditor(previous => receiveARPBlockView(previous, view));
      setNeedsRefresh(false);
    } catch (err) {
      if (reading.current === controller && !controller.signal.aborted) setError(errorMessage(err));
    } finally {
      if (reading.current === controller) {
        reading.current = null;
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void refresh();
    return () => {
      reading.current?.abort();
      writing.current?.abort();
      reading.current = null;
      writing.current = null;
    };
  }, [refresh]);

  const { view, selected, draft } = editor;
  const segment = view?.segments.find(item => item.id === selected);
  const canApply = canApplyARPBlockIsolation(editor) && !saving && !loading && !needsRefresh;

  const resetDraft = () => setEditor(previous => previous.view
    ? receiveARPBlockView({ ...previous, draft: null }, previous.view)
    : previous);

  const apply = async () => {
    if (!canApply || !draft || writing.current) return;
    reading.current?.abort();
    reading.current = null;
    const controller = new AbortController();
    writing.current = controller;
    setSaving(true);
    setError("");
    try {
      const next = await api<ARPBlockView>("POST", "/api/arp/filter", draft, { signal: controller.signal, timeoutMs: 65_000 });
      if (writing.current !== controller || controller.signal.aborted) return;
      setEditor(previous => receiveARPBlockView({ ...previous, draft: null }, next));
      setNeedsRefresh(false);
      toast("Настройка фильтра ARP сохранена", "ok");
    } catch (err) {
      if (writing.current === controller && !controller.signal.aborted) {
        setError(errorMessage(err));
        resetDraft();
        setNeedsRefresh(true);
      }
    } finally {
      if (writing.current === controller) {
        writing.current = null;
        setSaving(false);
      }
    }
  };

  const checked = !!(segment?.enabled || segment?.active);
  const busy = saving || loading || !!draft;
  const choose = (enabled: boolean) => setEditor(prev => editARPBlockIsolation(prev, enabled));

  return (
    <Card title="Фильтр ARP" head={
      <div className="flex flex-wrap items-center gap-2">
        {segment && view?.supported && !needsRefresh && !error && segment.eligible &&
          <Badge kind={segment.active ? "ok" : segment.enabled ? "bad" : "neutral"}>
            {segment.active ? segment.enabled ? "Работает" : "Временно включён" : segment.enabled ? "Не применён" : "Выключен"}
          </Badge>}
        <Button onClick={() => void refresh()} disabled={busy} aria-busy={loading}>
          {loading ? "Обновление…" : "Обновить"}
        </Button>
      </div>
    }>
      {error && <p role="alert" className="mb-3 text-sm text-bad [overflow-wrap:anywhere]">{error}</p>}
      {needsRefresh && <p role="status" className="mb-3 text-sm">Обновите состояние перед повторной попыткой.</p>}
      {view?.reason && <p role="status" className="text-sm text-muted-foreground">{view.reason}</p>}
      {view?.supported && !view.segments.length && <p role="status">Локальные сегменты не найдены.</p>}
      {view?.supported && segment && <>
        <div className="grid items-end gap-3 md:grid-cols-2">
          <Field label="Сегмент сети">
            <Select value={selected} disabled={busy} onChange={event => {
              const selected = event.target.value;
              setEditor(prev => ({ ...prev, selected }));
            }}>
              {view.segments.map(item => <option key={item.id} value={item.id}>
                {item.name || item.id}{item.address ? ` · ${item.address}` : ""}
              </option>)}
            </Select>
          </Field>
          <div className="flex min-h-9 flex-wrap items-center gap-2">
            <Switch checked={checked} onChange={choose} label="Блокировать ARP между клиентами"
              disabled={busy || needsRefresh || !!error || !view.revision || !segment.eligible} />
            {segment.active && !segment.enabled && segment.eligible &&
              <Button mini disabled={busy || needsRefresh || !!error} onClick={() => choose(true)}>Сохранить</Button>}
          </div>
        </div>
        <div className="mt-3 space-y-2 text-sm text-muted-foreground">
          {segment.reason && <p role="status" className="text-bad">{segment.reason}</p>}
          {segment.peer_isolation && <p>В Keenetic также включена изоляция Wi-Fi. Переключатель её не меняет.</p>}
          <p>Шлюз {segment.address} продолжит отвечать. Фильтр действует только на ARP через мост роутера.
            Устройства на одном коммутаторе или точке доступа могут видеть друг друга. IPv6 не меняется.</p>
          <p>Записи в <code>arp -a</code> исчезают по мере обновления кэша. Принтеры, ТВ и общие папки могут стать недоступны.</p>
        </div>
      </>}
      {draft && segment && <Modal title={draft.enabled ? "Включить фильтр ARP?" : "Отключить фильтр ARP?"}
        onClose={() => { if (!saving) resetDraft(); }}
        actions={<div className="flex justify-end gap-2">
          <Button disabled={saving} onClick={resetDraft}>Отмена</Button>
          <Button variant="primary" disabled={!canApply} onClick={() => void apply()}>
            {saving ? "Применение…" : "Подтвердить"}
          </Button>
        </div>}>
        <p className="mb-2 font-medium">{segment.name} · {segment.address}</p>
        {draft.enabled
          ? "Роутер перестанет пересылать ARP между клиентами этого сегмента. Доступ к локальным устройствам может прерваться. Панель восстановит фильтр при запуске."
          : "Роутер снова будет пересылать ARP между клиентами этого сегмента."}
      </Modal>}
    </Card>
  );
}
