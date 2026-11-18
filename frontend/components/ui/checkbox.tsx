"use client";
import * as React from "react";
import * as C from "@radix-ui/react-checkbox";
import { Check } from "lucide-react";
import { cn } from "@/lib/utils";

export function Checkbox({ className, ...props }: React.ComponentPropsWithoutRef<typeof C.Root>) {
  return (
    <C.Root className={cn("peer size-4 shrink-0 rounded-sm border border-input data-[state=checked]:bg-primary data-[state=checked]:text-primary-foreground", className)} {...props}>
      <C.Indicator className="flex items-center justify-center">
        <Check className="size-3" />
      </C.Indicator>
    </C.Root>
  );
}
