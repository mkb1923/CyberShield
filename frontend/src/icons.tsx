const paths:Record<string,string> = {
 dashboard:"M3 3h7v9H3zM14 3h7v5h-7zM3 16h7v5H3zM14 12h7v9h-7z",
 incidents:"M3 6h6l2 2h10v12H3zM8 12h8m-8 4h5",
 threats:"M12 3 2 20h20ZM12 9v4m0 3v.2",
 hunt:"M10 3a7 7 0 1 0 0 14 7 7 0 1 0 0-14m5 12 6 6M10 7v6m-3-3h6",
 logs:"M4 3h12l4 4v14H4ZM8 9h4m-4 4h8m-8 4h6",
 assets:"M12 2 3 7v10l9 5 9-5V7ZM3 7l9 5 9-5M12 12v10",
 rules:"M3 6h4m4 0h10M3 12h10m4 0h4M3 18h4m4 0h10M7 4h4v4H7zm6 6h4v4h-4zm-6 6h4v4H7z",
 playbooks:"M3 3h7v6H3zm11 12h7v6h-7zM6 9v9h8m-4-12h8v5m-3-2 3 3 3-3",
 response:"M12 2 3 6v6q0 6 9 10 9-4 9-10V6ZM8 12l3 3 5-6",
 intel:"M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20m0 0q-8 10 0 20 8-10 0-20M2 12h20",
 reports:"M3 3v18h18M8 16v-4m5 4V6m5 10V9",
 system:"M2 12h5l3-8 4 16 3-8h5",
 settings:"M3 5h18v6H3zm0 10h18v5H3zM7 8h1m-1 9.5h1",
 bell:"M5 16h14l-2-3V9a5 5 0 0 0-10 0v4ZM10 20q2 2 4 0",
 menu:"M3 5h18v14H3zM9 5v14",
 sun:"M12 7a5 5 0 1 0 0 10 5 5 0 1 0 0-10M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1",
 moon:"M20 15A9 9 0 0 1 9 3a9.5 9.5 0 1 0 11 12Z",
 exit:"M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5",
 copy:"M8 8h12v13H8zM4 16V3h11",
};
export function Icon({name}:{name:string}) {
 return <svg className="icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name]}/></svg>;
}
