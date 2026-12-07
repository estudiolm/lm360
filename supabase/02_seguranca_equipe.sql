-- LM 360° · ajuste de segurança e liberação de equipe
-- Rodar uma vez no Supabase: SQL Editor > New query > colar > Run

create or replace function public.liberar_acesso(p_email text, p_papel text default 'fisio') returns text
language plpgsql security definer set search_path = public as $$
declare uid uuid;
begin
  if not exists (select 1 from public.equipe where user_id = auth.uid() and papel = 'admin') then
    raise exception 'Apenas administradores podem liberar acesso';
  end if;
  select id into uid from auth.users where lower(email) = lower(trim(p_email));
  if uid is null then
    return 'nao_encontrado';
  end if;
  insert into public.equipe(user_id, email, papel) values (uid, lower(trim(p_email)), coalesce(p_papel,'fisio'))
  on conflict (user_id) do update set papel = excluded.papel;
  return 'ok';
end $$;
revoke all on function public.liberar_acesso(text, text) from public, anon;
grant execute on function public.liberar_acesso(text, text) to authenticated;

create or replace function public.remover_acesso(p_user uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.equipe where user_id = auth.uid() and papel = 'admin') then
    raise exception 'Apenas administradores';
  end if;
  if p_user = auth.uid() then raise exception 'Você não pode remover o próprio acesso'; end if;
  delete from public.equipe where user_id = p_user;
end $$;
revoke all on function public.remover_acesso(uuid) from public, anon;
grant execute on function public.remover_acesso(uuid) to authenticated;

alter function public.touch_updated() set search_path = public;
revoke all on function public.bootstrap_equipe() from public, anon, authenticated;
revoke all on function public.audita() from public, anon, authenticated;
revoke all on function public.is_equipe() from public, anon;
grant execute on function public.is_equipe() to authenticated;
