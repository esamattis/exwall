import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, setLogLevel, type LogLevel, type LogLevelStatus } from "./api.ts";
import {
    CheckIcon,
    ChevronIcon,
    ErrorBanner,
    SlidersIcon,
    Spinner,
    useToast,
} from "./components.tsx";

/** The query caching the active and configured application log levels. */
const logLevelKey = ["log-level"];

/** Available log levels in verbosity order with short descriptions. */
const logLevels: { value: LogLevel; label: string; description: string }[] = [
    { value: "debug", label: "debug", description: "Verbose diagnostics" },
    { value: "info", label: "info", description: "Normal operational messages" },
    { value: "warning", label: "warning", description: "Recoverable problems" },
    { value: "error", label: "error", description: "Failures only" },
];

/** A header button whose popover switches the runtime application log level. */
export function LogLevelButton() {
    const client = useQueryClient();
    const toast = useToast();
    const status = useQuery({
        queryKey: logLevelKey,
        queryFn: () => api<LogLevelStatus>("log-level"),
        refetchInterval: 30_000,
    });
    const [open, setOpen] = useState(false);
    const container = useRef<HTMLDivElement>(null);
    const update = useMutation({
        mutationFn: setLogLevel,
        onSuccess: async (data) => {
            await client.cancelQueries({ queryKey: logLevelKey });
            client.setQueryData(logLevelKey, data);
            setOpen(false);
            toast(
                data.level === data.configured
                    ? `Log level reset to ${data.level}.`
                    : `Log level set to ${data.level} until restart.`,
            );
        },
    });
    useEffect(() => {
        if (!open) {
            return undefined;
        }
        const close = (event: MouseEvent | KeyboardEvent) => {
            if (
                (event instanceof KeyboardEvent && event.key === "Escape") ||
                (event instanceof MouseEvent &&
                    event.target instanceof Node &&
                    !container.current?.contains(event.target))
            ) {
                setOpen(false);
            }
        };
        document.addEventListener("mousedown", close);
        document.addEventListener("keydown", close);
        return () => {
            document.removeEventListener("mousedown", close);
            document.removeEventListener("keydown", close);
        };
    }, [open]);

    const current = status.data;
    const overridden = current !== undefined && current.level !== current.configured;
    let title = "Log level";
    if (current) {
        title = overridden
            ? `Log level: ${current.level} (reverts to ${current.configured} on restart)`
            : `Log level: ${current.level}`;
    }

    return (
        <div ref={container} className="relative">
            <button
                type="button"
                className={
                    overridden
                        ? "btn btn-secondary border-sky-400/30 text-sky-200"
                        : "btn btn-ghost"
                }
                aria-expanded={open}
                aria-controls="log-level-picker"
                disabled={current === undefined || update.isPending}
                title={title}
                onClick={() => {
                    update.reset();
                    setOpen((previous) => !previous);
                }}
            >
                {update.isPending ? <Spinner /> : <SlidersIcon />}
                <span>Log: {current?.level ?? "…"}</span>
                <ChevronIcon className={`size-3.5 transition ${open ? "rotate-180" : ""}`} />
            </button>
            {open && current && (
                <div
                    id="log-level-picker"
                    className="panel absolute right-0 z-40 mt-2 w-64 bg-zinc-900 p-2 shadow-2xl shadow-black/50"
                >
                    <p className="field-label px-2 pt-1 pb-1.5">Log level</p>
                    <div role="radiogroup" aria-label="Log level" className="space-y-0.5">
                        {logLevels.map((option) => {
                            const selected = current.level === option.value;
                            const isDefault = current.configured === option.value;
                            return (
                                <button
                                    key={option.value}
                                    type="button"
                                    role="radio"
                                    aria-checked={selected}
                                    disabled={update.isPending}
                                    className={`flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left transition ${
                                        selected
                                            ? "bg-white/10 text-white"
                                            : "text-zinc-300 hover:bg-white/5 hover:text-white"
                                    }`}
                                    onClick={() => {
                                        if (selected) {
                                            setOpen(false);
                                        } else {
                                            update.mutate(option.value);
                                        }
                                    }}
                                >
                                    <span className="flex size-4 shrink-0 items-center justify-center text-sky-300">
                                        {selected && <CheckIcon className="size-3.5" />}
                                    </span>
                                    <span className="min-w-0 flex-1">
                                        <span className="flex items-center gap-1.5 font-mono text-xs font-medium">
                                            {option.label}
                                            {isDefault && (
                                                <span className="rounded bg-white/10 px-1 py-0.5 font-sans text-[10px] font-normal text-zinc-400">
                                                    default
                                                </span>
                                            )}
                                        </span>
                                        <span className="block text-xs text-zinc-400">
                                            {option.description}
                                        </span>
                                    </span>
                                </button>
                            );
                        })}
                    </div>
                    {update.error && (
                        <div className="mt-2 px-1">
                            <ErrorBanner>{update.error.message}</ErrorBanner>
                        </div>
                    )}
                    <p className="mt-2 border-t border-white/10 px-2 pt-2 text-xs text-zinc-500">
                        Applies immediately. Reverts to{" "}
                        <span className="font-mono text-zinc-400">{current.configured}</span> on
                        restart.
                    </p>
                </div>
            )}
        </div>
    );
}
