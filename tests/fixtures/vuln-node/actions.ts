"use server";

export async function deleteAccount(id: string) {
  return prisma.user.delete({ where: { id } });
}
