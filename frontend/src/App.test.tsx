import { render, screen } from '@testing-library/react'
import { expect, test } from 'vitest'

import { App } from './App'

test('renders the app shell with a skip link to the main content', () => {
  render(<App />)

  expect(screen.getByRole('banner').textContent).toBe('Vulnerability Intelligence Platform')
  expect(screen.getByRole('heading', { level: 1, name: 'Dashboard' })).toBeTruthy()

  const skipLink = screen.getByRole('link', { name: 'Skip to main content' })
  expect(skipLink.getAttribute('href')).toBe(`#${screen.getByRole('main').id}`)
})
