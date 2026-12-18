import type { SiteBlock, SiteCheckedPage } from './api';

/** Repair an impossible legacy count only when the stored page aliases prove the mapping. */
export function repairPageCount(rest: string, blocks: SiteBlock[], pages: SiteCheckedPage[], omitted: boolean): string {
  return rest.replace(/ on (\d+) of (\d+) pages/, (match, found, total) => {
    if (Number(found) <= Number(total)) return match;
    const aliases = new Map<string, number>();
    let ambiguous = false;
    const add = (url: string, index: number) => {
      if (aliases.has(url) && aliases.get(url) !== index) ambiguous = true;
      else aliases.set(url, index);
    };
    for (const page of pages) {
      add(page.url, page.index);
      if (page.probe) for (const load of page.loads) if (load.landing) add(load.landing, page.index);
    }
    const matched = new Set<number>();
    let complete = !omitted && !ambiguous && pages.length === Number(total);
    for (const block of blocks) for (const finding of block.findings) {
      if (finding.pages_more || !finding.pages.length) complete = false;
      for (const url of finding.pages) {
        const index = aliases.get(url);
        if (index === undefined) complete = false; else matched.add(index);
      }
    }
    return complete ? ` on ${matched.size} of ${total} pages` : ' · page count unavailable; see the evidence below';
  });
}
