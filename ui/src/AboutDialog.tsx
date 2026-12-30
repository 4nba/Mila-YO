import { useEffect, useRef } from "react";
import { Icon } from "./icons";

const REPO_URL = "https://github.com/4nba/Mila-YO";
const RELEASES_URL = `${REPO_URL}/releases`;
const ISSUES_URL = `${REPO_URL}/issues`;

interface AboutDialogProps {
  open: boolean;
  version: string;
  onClose: () => void;
  onOpenExternal: (url: string) => void;
}

export function AboutDialog({ open, version, onClose, onOpenExternal }: AboutDialogProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeRef.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== "Tab") return;
      const focusable = dialogRef.current?.querySelectorAll<HTMLElement>(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      if (!focusable || focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      previous?.focus();
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="modal-overlay"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        className="about-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="about-title"
        aria-describedby="about-desc"
        ref={dialogRef}
      >
        <button
          type="button"
          className="icon-btn modal-close"
          onClick={onClose}
          aria-label="Закрыть окно «О программе»"
          title="Закрыть"
        >
          <Icon name="close" size={18} />
        </button>

        <div className="about-hero">
          <div className="about-logo" aria-hidden="true">
            M
          </div>
          <div>
            <div className="about-kicker">О программе</div>
            <h2 id="about-title" className="about-title">
              Mila YO
            </h2>
            <p id="about-desc" className="about-desc">
              Открытый набор инструментов для обхода блокировок и цензуры на Windows: DPI-обход,
              Smart-DNS, WARP AWG и MASQUE, Telegram WS Proxy и системный TUN.
            </p>
          </div>
        </div>

        <div className="about-chips">
          <span className="badge accent mono">v{version}</span>
          <span className="badge ok">MIT License</span>
          <span className="badge">Windows · x86_64</span>
        </div>

        <dl className="about-facts">
          <div>
            <dt>Версия</dt>
            <dd className="mono">v{version}</dd>
          </div>
          <div>
            <dt>Разработчики</dt>
            <dd>Mila YO Contributors</dd>
          </div>
          <div>
            <dt>Лицензия</dt>
            <dd>MIT License</dd>
          </div>
          <div>
            <dt>Платформа</dt>
            <dd>Windows 10/11 · x86_64</dd>
          </div>
          <div>
            <dt>Репозиторий</dt>
            <dd>
              <button
                type="button"
                className="about-inline-link"
                onClick={() => onOpenExternal(REPO_URL)}
                title="Открыть репозиторий в браузере"
              >
                github.com/4nba/Mila-YO
                <Icon name="external" size={13} />
              </button>
            </dd>
          </div>
          <div>
            <dt>Технологии</dt>
            <dd>Rust · Tauri 2 · React</dd>
          </div>
        </dl>

        <div className="about-links">
          <button
            type="button"
            className="about-link-card"
            onClick={() => onOpenExternal(REPO_URL)}
            title="Открыть исходный код на GitHub"
          >
            <span className="about-link-icon">
              <Icon name="github" size={18} />
            </span>
            <span className="about-link-text">
              <strong>GitHub</strong>
              <small>Исходный код</small>
            </span>
            <Icon name="external" size={13} className="about-link-ext" />
          </button>
          <button
            type="button"
            className="about-link-card"
            onClick={() => onOpenExternal(RELEASES_URL)}
            title="Открыть список релизов"
          >
            <span className="about-link-icon">
              <Icon name="tag" size={18} />
            </span>
            <span className="about-link-text">
              <strong>Релизы</strong>
              <small>Скачать сборку</small>
            </span>
            <Icon name="external" size={13} className="about-link-ext" />
          </button>
          <button
            type="button"
            className="about-link-card"
            onClick={() => onOpenExternal(ISSUES_URL)}
            title="Открыть задачи и предложения на GitHub"
          >
            <span className="about-link-icon">
              <Icon name="message" size={18} />
            </span>
            <span className="about-link-text">
              <strong>Проблемы</strong>
              <small>Issues и идеи</small>
            </span>
            <Icon name="external" size={13} className="about-link-ext" />
          </button>
        </div>

        <div className="about-credits">
          <strong>Основано на open-source</strong>
          <p>
            VelaMirel · usque-rs · tg-ws-proxy-rs — компоненты распространяются по лицензии MIT.
          </p>
        </div>

        <div className="about-footer">
          <span>© 2026 Mila YO Contributors</span>
          <button type="button" className="btn" onClick={onClose} ref={closeRef}>
            Закрыть
          </button>
        </div>
      </div>
    </div>
  );
}
