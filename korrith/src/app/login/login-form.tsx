"use client";

import * as React from "react";
import { useFormState, useFormStatus } from "react-dom";

import { authenticate } from "@/lib/actions";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

function SubmitButton() {
  const { pending } = useFormStatus();
  return (
    <Button type="submit" className="w-full" disabled={pending}>
      {pending ? "Signing in..." : "Sign in"}
    </Button>
  );
}

export function LoginForm() {
  const [error, formAction] = useFormState(authenticate, undefined);

  return (
    <Card className="w-full max-w-sm">
      <CardHeader className="space-y-3">
        {/* Korrith icon: colored on light, white on dark. */}
        <div className="flex h-10 w-10 items-center justify-center">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/brand/icon-color.png" alt="Korrith" width={40} height={40} className="dark:hidden" style={{ objectFit: "contain" }} />
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/brand/icon-white.png" alt="" aria-hidden="true" width={40} height={40} className="hidden dark:block" style={{ objectFit: "contain" }} />
        </div>
        <div>
          <CardTitle className="text-xl">Sign in to Korrith</CardTitle>
          <CardDescription>
            The operations surface for clients, websites, security and Argus.
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <form action={formAction} className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="email">Email</Label>
            <Input
              id="email"
              name="email"
              type="email"
              autoComplete="email"
              placeholder="owner@korrith.com"
              required
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="password">Password</Label>
            <Input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              required
            />
          </div>
          {error ? (
            <p className="text-sm text-destructive" role="alert">
              {error}
            </p>
          ) : null}
          <SubmitButton />
        </form>
      </CardContent>
    </Card>
  );
}
