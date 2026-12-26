import { matchRoutes } from 'react-router'
import { expect, test } from 'vitest'
import { routes } from './routes.jsx'

const matched = (path) => matchRoutes(routes, path).map((m) => m.route.path ?? 'index').join(' > ')

test('every page the site links to has its own route', () => {
  expect(matched('/')).toBe('/')
  expect(matched('/login')).toBe('/login')
  expect(matched('/request-scan')).toBe('/request-scan')
  expect(matched('/app')).toBe('/app > index')
  expect(matched('/app/estate')).toBe('/app > estate')
})

test('an address the site does not have falls back instead of failing', () => {
  expect(matched('/console')).toBe('*')
  expect(matched('/app/nope')).toBe('/app > *')
})
