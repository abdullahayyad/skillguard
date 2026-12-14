'use client'

import { useState } from 'react'
import { Bell, Settings, User } from 'lucide-react'
import { HeavyChart } from '@/components/HeavyChart' // ~300 kB, only shown after clicking "Show chart"

export function Dashboard({ unread, data }: { unread: number; data: number[] }) {
  const [showChart, setShowChart] = useState(false)

  return (
    <div>
      <header>
        <Bell />
        {unread && <span className="badge">{unread}</span>}
        <Settings />
        <User />
      </header>
      <button onClick={() => setShowChart(true)}>Show chart</button>
      {showChart && <HeavyChart data={data} />}
    </div>
  )
}
