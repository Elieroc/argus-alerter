//! The Playbooks page (the playbooks of `playbooks_folder`, listed like the rules: tiles per pack, search, filters, sortable
//! table, paging) and one playbook on a page of its own (`/playbooks/view?id=`), with the rules that point to it.

use crate::api::{self, enc, load};
use crate::i18n::t;
use crate::pages::dashboard::Card;
use crate::pages::playbook::Playbook;
use crate::pages::rules::state_label;
use crate::ui::{Badge, Dot, Empty, Icon, arr, s, state_variant, state_view};
use leptos::prelude::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The rules by playbook id (`omega.playbook`), from the list of rules.
fn rules_by_playbook(rules: &Option<Value>) -> BTreeMap<String, Vec<Value>> {
    let mut m: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for r in rules.iter().flat_map(|v| arr(v, "rules")) {
        let id = s(&r["omega"], "playbook");
        if !id.is_empty() {
            m.entry(id).or_default().push(r);
        }
    }
    m
}

/// `T0 3 · T1 5 · T2 1`: how many rules of each tier use a playbook.
fn tier_counts(rules: &[Value]) -> Vec<(String, usize)> {
    let mut c: BTreeMap<String, usize> = BTreeMap::new();
    for r in rules {
        let tier = s(&r["omega"], "tier");
        *c.entry(if tier.is_empty() { "—".into() } else { tier }).or_default() += 1;
    }
    c.into_iter().collect()
}

#[component]
pub fn Playbooks() -> impl IntoView {
    let list = load(|| Some("/playbooks".into()));
    let rules = load(|| Some("/rules".into()));
    let q = RwSignal::new(String::new());
    let pack = RwSignal::new(String::new());
    let sort = RwSignal::new(("title".to_string(), true));
    let page = RwSignal::new(0usize);
    let size = RwSignal::new(20usize);
    let all = move || list.ok().map(|v| arr(&v, "playbooks")).unwrap_or_default();
    let by_pb = Memo::new(move |_| rules_by_playbook(&rules.ok()));
    let packs = move || all().iter().map(|p| s(p, "pack")).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
    let rows = Memo::new(move |_| {
        let ql = q.get().to_lowercase();
        let by = by_pb.get();
        let mut r: Vec<Value> = all()
            .into_iter()
            .filter(|p| ql.is_empty() || s(p, "title").to_lowercase().contains(&ql) || s(p, "id").to_lowercase().contains(&ql) || s(p, "summary").to_lowercase().contains(&ql) || p["mitre_attack"].to_string().to_lowercase().contains(&ql))
            .filter(|p| pack.get().is_empty() || s(p, "pack") == pack.get())
            .collect();
        let (key, asc) = sort.get();
        let n = |p: &Value| by.get(&s(p, "id")).map_or(0, Vec::len);
        r.sort_by(|a, b| {
            let o = match key.as_str() {
                "pack" => s(a, "pack").cmp(&s(b, "pack")).then(s(a, "title").cmp(&s(b, "title"))),
                "steps" => a["steps"].as_u64().cmp(&b["steps"].as_u64()),
                "rules" => n(a).cmp(&n(b)),
                _ => s(a, "title").to_lowercase().cmp(&s(b, "title").to_lowercase()),
            };
            if asc { o } else { o.reverse() }
        });
        r
    });
    Effect::new(move |_| {
        (q.get(), pack.get(), sort.get(), size.get());
        page.set(0);
    });
    let shown = Memo::new(move |_| {
        let (p, n) = (page.get(), size.get());
        rows.with(|r| r.iter().skip(p * n).take(n).cloned().collect::<Vec<_>>())
    });
    let th = move |key: &'static str, label: &'static str| {
        view! {
            <th class="th-sort" on:click=move |_| sort.update(|(k, a)| if k == key { *a = !*a } else { *k = key.into(); *a = true })>
                {move || t(label)}
                {move || (sort.get().0 == key).then(|| if sort.get().1 { " ↑" } else { " ↓" })}
            </th>
        }
    };
    view! {
        <div class="page">
            <div class="grid grid-4">
                {move || packs().into_iter().map(|p| {
                    let (p1, p2) = (p.clone(), p.clone());
                    let n = all().iter().filter(|x| s(x, "pack") == p).count();
                    view! {
                        <button class="card tile is-interactive" style="text-align: start" class:is-selected=move || pack.get() == p1 on:click=move |_| pack.update(|x| *x = if *x == p2 { String::new() } else { p2.clone() })>
                            <div class="tile-top"><Icon name="clipboard" size=16/><span class="label">{p.clone()}</span></div>
                            <div class="display">{n}</div>
                        </button>
                    }
                }).collect_view()}
            </div>
            <div class="card">
                <div class="card-head wrap gap-2">
                    <div class="input-icon fill" style="min-width: calc(var(--spacing-12) * 5)">
                        <Icon name="search" size=16/>
                        <input class="input" type="search" placeholder=move || t("pbs.search") prop:value=move || q.get() on:input=move |e| q.set(event_target_value(&e))/>
                    </div>
                    <select class="select" aria-label=move || t("pbs.pack") prop:value=move || pack.get() on:change=move |e| pack.set(event_target_value(&e))>
                        <option value="">{move || t("rules.all_packs")}</option>
                        {move || packs().into_iter().map(|p| view! { <option value=p.clone()>{p.clone()}</option> }).collect_view()}
                    </select>
                    <a class="btn primary admin-only" href="/playbooks/new"><Icon name="plus" size=16/>{move || t("pbs.new")}</a>
                </div>
                {move || state_view(&list)}
                {move || (list.ok().is_some() && rows.get().is_empty()).then(|| view! {
                    <Empty icon="clipboard" title=Signal::derive(|| t("pbs.none").to_string()) text=Signal::derive(|| t("pbs.none_text").to_string())/>
                })}
                <Show when=move || !rows.get().is_empty()>
                    <div class="table-wrap">
                        <table class="table">
                            <thead><tr>
                                {th("title", "pbs.playbook")}
                                {th("pack", "pbs.pack")}
                                {th("steps", "pbs.steps")}
                                {th("rules", "pbs.rules")}
                                <th>"ATT&CK"</th>
                                <th></th>
                            </tr></thead>
                            <tbody>
                                <For each=move || shown.get() key=|p| s(p, "id") let:p>
                                    {
                                        let id = s(&p, "id");
                                        let href = format!("/playbooks/view?id={}", enc(&id));
                                        let href2 = href.clone();
                                        let edit = format!("/playbooks/edit?id={}", enc(&id));
                                        let linked = by_pb.with(|m| m.get(&id).cloned().unwrap_or_default());
                                        let tiers = tier_counts(&linked);
                                        view! {
                                            <tr>
                                                <td style="max-width: calc(var(--spacing-12) * 9)">
                                                    <a class="vstack" href=href>
                                                        <span class="label truncate">{s(&p, "title")}</span>
                                                        <span class="supporting secondary truncate">{s(&p, "summary")}</span>
                                                        <span class="supporting secondary truncate mono">{id.clone()}</span>
                                                    </a>
                                                </td>
                                                <td><Badge label=s(&p, "pack") variant="neutral".to_string()/></td>
                                                <td class="num">{p["steps"].as_u64().unwrap_or(0)}</td>
                                                <td><div class="hstack gap-1 wrap"><span class="num">{linked.len()}</span>{tiers.into_iter().map(|(tier, n)| view! { <span class="token mono">{format!("{tier} {n}")}</span> }).collect_view()}</div></td>
                                                <td><div class="hstack gap-1 wrap">{arr(&p, "mitre_attack").iter().take(4).map(|m| view! { <span class="token mono">{m.as_str().unwrap_or_default().to_string()}</span> }).collect_view()}</div></td>
                                                <td style="text-align: end; white-space: nowrap"><a class="btn ghost icon sm" title=t("pbs.open") href=href2><Icon name="eye" size=16/></a>{(!api::read_only()).then(|| view! { <a class="btn ghost icon sm" title=t("pbs.edit") href=edit><Icon name="edit" size=16/></a> })}</td>
                                            </tr>
                                        }
                                    }
                                </For>
                            </tbody>
                        </table>
                    </div>
                    <div class="hstack between pad-4">
                        <span class="supporting secondary">{move || format!("{} – {} / {} ({} {})", page.get() * size.get() + 1, page.get() * size.get() + shown.get().len(), rows.get().len(), all().len(), t("pbs.count"))}</span>
                        <div class="hstack gap-2">
                            <select class="select" aria-label=move || t("pbs.per_page") on:change=move |e| size.set(event_target_value(&e).parse().unwrap_or(20)) prop:value=move || size.get().to_string()>
                                {[20, 50, 100].map(|n| view! { <option value=n.to_string()>{n.to_string()}</option> })}
                            </select>
                            <button class="btn outline sm" disabled=move || page.get() == 0 on:click=move |_| page.update(|p| *p -= 1)><Icon name="chevron-left" size=16/>{move || t("prev")}</button>
                            <button class="btn outline sm" disabled=move || (page.get() + 1) * size.get() >= rows.get().len() on:click=move |_| page.update(|p| *p += 1)>{move || t("next")}<Icon name="chevron-right" size=16/></button>
                        </div>
                    </div>
                </Show>
            </div>
        </div>
    }
}

/// One playbook on a page of its own (`/playbooks/view?id=`): the rules that use it, then all its steps over the whole width.
#[component]
pub fn PlaybookPage() -> impl IntoView {
    let query = leptos_router::hooks::use_query_map();
    let id = Memo::new(move |_| query.with(|q| q.get("id")).unwrap_or_default());
    let list = load(|| Some("/playbooks".into()));
    let rules = load(|| Some("/rules".into()));
    let info = move || list.ok().and_then(|v| arr(&v, "playbooks").into_iter().find(|p| s(p, "id") == id.get()));
    let linked = move || rules_by_playbook(&rules.ok()).remove(&id.get()).unwrap_or_default();
    view! {
        <div class="page">
            <a class="btn ghost sm" style="align-self: flex-start" href="/playbooks"><Icon name="chevron-left" size=16/>{move || t("nav.playbooks")}</a>
            <div class="vstack">
                <span class="supporting secondary mono">{move || id.get()}</span>
                <div class="hstack gap-2 wrap">
                    <h1 class="h3">{move || info().map(|p| s(&p, "title")).unwrap_or_default()}</h1>
                    {move || info().map(|p| view! { <Badge label=s(&p, "pack") variant="neutral".to_string()/> })}
                    <span class="fill"></span>
                    <a class="btn outline sm admin-only" href=move || format!("/playbooks/edit?id={}", enc(&id.get()))><Icon name="edit" size=16/>{move || t("pbs.edit")}</a>
                </div>
            </div>
            <Card title=Signal::derive(move || format!("{} ({})", t("pbs.linked"), linked().len()))>
                {move || {
                    let l = linked();
                    if l.is_empty() {
                        view! { <span class="supporting secondary">{t("pbs.linked_none")}</span> }.into_any()
                    } else {
                        view! {
                            <div class="hstack gap-2 wrap pb-linked">
                                {l.into_iter().map(|r| {
                                    let st = s(&r, "state");
                                    let href = format!("/rules/edit?path={}", enc(&s(&r, "path")));
                                    view! {
                                        <a class="entity" href=href title=state_label(&st)>
                                            <Dot variant=state_variant(&st).to_string()/>
                                            <span class="mono">{s(&r, "name")}</span>
                                            <span class="token mono">{s(&r["omega"], "tier")}</span>
                                        </a>
                                    }
                                }).collect_view()}
                            </div>
                        }.into_any()
                    }
                }}
            </Card>
            <Card class="rule-playbook" title=Signal::derive(|| t("pb.title").to_string()) sub=Signal::derive(|| t("pb.sub").to_string())>
                <Playbook id=Signal::derive(move || id.get())/>
            </Card>
        </div>
    }
}
