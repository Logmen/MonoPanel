/** The areas of an ordinary account; every other page is for administrators.
 *  The menu shows these, and the layout puts a note in place of the others when
 *  they are opened by address: the API would refuse what their buttons do. */
const own = ['/', '/sites', '/users', '/databases', '/mail', '/files', '/jobs', '/audit', '/settings'];

export function ownArea(path: string): boolean {
  return own.some((p) => path === p || (p !== '/' && path.startsWith(p + '/')));
}
