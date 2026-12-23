/** One stylesheet for every self-contained HTML report. It loads nothing and prints on paper. */
export const REPORT_STYLE = `
:root{color-scheme:light dark;--page:#fff;--ink:#131a1f;--muted:#55626b;--line:#d3dbdf;--wash:#f1f4f5;--ok:#0a6e4d;--gap:#8a5200;--bad:#b0261d;font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
@media(prefers-color-scheme:dark){:root{--page:#0e1316;--ink:#e6edf0;--muted:#9dabb3;--line:#2a353b;--wash:#151c20;--ok:#4fcb99;--gap:#edb255;--bad:#ff8a7e}}
*{box-sizing:border-box}
body{max-width:64rem;margin:0 auto;padding:3rem 2rem 4rem;line-height:1.55;background:var(--page);color:var(--ink)}
a{color:inherit;text-underline-offset:.2em}
:focus-visible{outline:2px solid var(--ink);outline-offset:3px}
.skip{position:absolute;top:-5rem}
.skip:focus{top:0;background:var(--page);padding:1rem}
h1{margin:0;font-size:clamp(1.6rem,4vw,2.25rem);line-height:1.15;letter-spacing:-.02em;text-wrap:balance}
h2{margin:2.5rem 0 .75rem;font-size:1.2rem;line-height:1.3}
p{max-width:68ch}
.meta{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:.35rem 1.25rem;margin:1.5rem 0}
.meta strong{font-weight:400;color:var(--muted)}
.meta>*{min-width:0}
.boundary{padding:.875rem 1rem;border-radius:.5rem;background:var(--wash)}
.summary{display:flex;gap:.25rem 1.5rem;flex-wrap:wrap}
nav{display:flex;gap:.5rem 1.25rem;flex-wrap:wrap;margin:1.5rem 0 0;padding-top:1rem;border-top:1px solid var(--line)}
.table-scroll{overflow-x:auto}
.table-scroll table{min-width:36rem}
table{width:100%;border-collapse:collapse}
caption{padding:0 0 .5rem;text-align:left;color:var(--muted)}
th,td{padding:.6rem 1rem .6rem 0;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
thead th{font-size:.875rem;font-weight:600;color:var(--muted)}
tbody th{font-weight:400}
code{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:.875em}
code,td,th,li,h1{overflow-wrap:anywhere}
ul{padding-left:1.25rem}
li{margin:.4rem 0}
.status{font-weight:600}
.status-satisfied,.status-verified{color:var(--ok)}
.status-conflicting,.status-unresolved{color:var(--bad)}
.status-missing,.status-unknown,.status-unsupported{color:var(--gap)}
@media(max-width:40rem){body{padding:1.5rem 1rem 3rem}.meta{grid-template-columns:1fr;gap:0}.meta>:nth-child(even){margin-bottom:.6rem}}
@media print{:root{--page:#fff;--ink:#000;--muted:#444;--line:#bbb;--wash:#fff;--ok:#000;--gap:#000;--bad:#000}body{max-width:none;padding:0}nav,.skip{display:none}thead{display:table-header-group}tr{break-inside:avoid}h2{break-after:avoid}.table-scroll{overflow:visible}.table-scroll table{min-width:0}.boundary{border:1px solid #bbb}a{text-decoration:none}}
`;
