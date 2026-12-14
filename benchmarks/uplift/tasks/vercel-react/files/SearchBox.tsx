'use client'

import { useEffect, useState } from 'react'

export function SearchBox({ items }: { items: { id: string; name: string }[] }) {
  const [query, setQuery] = useState('')
  const [filtered, setFiltered] = useState(items)

  useEffect(() => {
    setFiltered(items.filter((i) => i.name.toLowerCase().includes(query.toLowerCase())))
  }, [items, query])

  function Row({ name }: { name: string }) {
    return <li>{name}</li>
  }

  return (
    <div>
      <input value={query} onChange={(e) => setQuery(e.target.value)} />
      <ul>
        {filtered.map((i) => (
          <Row key={i.id} name={i.name} />
        ))}
      </ul>
    </div>
  )
}
