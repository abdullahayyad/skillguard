import { getUser, getOrders, getRecommendations } from '@/lib/api'
import { OrderList } from '@/components/OrderList'

export default async function AccountPage({ params }: { params: { id: string } }) {
  const user = await getUser(params.id)
  const orders = await getOrders(params.id)
  const recommendations = await getRecommendations(params.id)

  return (
    <main>
      <h1>{user.name}</h1>
      <OrderList orders={orders} />
      <section>
        {recommendations.map((r) => (
          <a key={r.id} href={r.url}>{r.title}</a>
        ))}
      </section>
    </main>
  )
}
