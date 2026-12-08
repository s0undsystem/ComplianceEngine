# Account data flows

One file per channel that account data passes through. The collector
`account-data-flows` draws each file as a numbered data-flow diagram for
PCI DSS 1.2.4 and keeps the file itself in the artifact beside the drawing.

A flow is a draft until the team that runs the channel fills in
`reviewed_by` and `reviewed_on`. The drawing says so on its face, and the
collector reads `fail` while any current flow is unreviewed or its review
is older than a year. Review means: the owner has read the steps and the
protection notes and confirms they describe production today.

When a channel changes, change the file in a pull request. When a channel
stops carrying account data, set `status: retired` and `retired_on`
instead of deleting the file: the QSA needs to see that the flow existed
and when it ended.

Fields: `id`, `title`, `channel` (mail, phone, web, batch), `owner` (team),
`status` (current, retired), `reviewed_by`, `reviewed_on`, `basis`,
`nodes` (`id`, `label`, `kind`, `zone`, optional `detail`), `steps`
(`from`, `to`, `text`, optional `data`, `transit`, `both_ways`), and
`at_rest` (`node`, `data`, `encryption`).
