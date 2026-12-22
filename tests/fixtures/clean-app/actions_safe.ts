"use server";

export async function updateProfile(displayName: string) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");
  return prisma.user.update({ where: { id: session.user.id }, data: { displayName } });
}
