"use client";

/**
 * The public pages' one piece of script. The pages work without it; this copies commands ([data-copy]) and closes the
 * phone menu after a link that only moves within the page. By delegation, so nothing else on the page has to hydrate.
 */
import { useEffect, useState } from "react";

export function Enhancer() {
  const [status, setStatus] = useState("");
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    const onClick = async (event: MouseEvent) => {
      if (!(event.target instanceof Element)) return;
      if (event.target.closest("#site-menu a")) document.getElementById("site-menu")?.hidePopover?.();
      const button = event.target.closest<HTMLElement>("[data-copy]");
      if (!button) return;
      try {
        await navigator.clipboard.writeText(button.dataset.copy ?? "");
        button.dataset.state = "copied";
        setStatus("Copied");
      } catch {
        setStatus("The browser refused access to the clipboard. Select the text and copy it yourself.");
      }
      clearTimeout(timer);
      timer = setTimeout(() => {
        delete button.dataset.state;
        setStatus("");
      }, 1600);
    };
    document.addEventListener("click", onClick);
    return () => {
      document.removeEventListener("click", onClick);
      clearTimeout(timer);
    };
  }, []);
  return <span className="sr-only" role="status">{status}</span>;
}
