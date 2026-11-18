"use client";
import { createContext, useContext } from "react";

export type Me = { id: string; email: string; full_name: string; role: "admin" | "analyst" | "viewer" };
export const MeContext = createContext<Me | null>(null);
export const useMe = () => useContext(MeContext);
export const canEdit = (me: Me | null) => !!me && (me.role === "admin" || me.role === "analyst");
export const isAdmin = (me: Me | null) => me?.role === "admin";
