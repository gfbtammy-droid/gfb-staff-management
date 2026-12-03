-- Private bucket for signed show cause scans (personal data, PDPA). Admin (HR) only.
-- Run after setup.sql. Safe to run twice.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('scans', 'scans', false, 20971520, array['application/pdf','image/jpeg','image/png','image/webp'])
on conflict (id) do update set public = false, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "scans admin read" on storage.objects;
drop policy if exists "scans admin insert" on storage.objects;
drop policy if exists "scans admin delete" on storage.objects;
create policy "scans admin read" on storage.objects for select to authenticated
  using (bucket_id = 'scans' and public.app_role() = 'Admin');
create policy "scans admin insert" on storage.objects for insert to authenticated
  with check (bucket_id = 'scans' and public.app_role() = 'Admin' and (name like 'showcause/%' or name like 'training/%'));
create policy "scans admin delete" on storage.objects for delete to authenticated
  using (bucket_id = 'scans' and public.app_role() = 'Admin');
