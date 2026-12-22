"use server";

export async function signup(email: string, ip: string) {
  await checkRateLimit(ip);
  return prisma.user.create({ data: { email } });
}
