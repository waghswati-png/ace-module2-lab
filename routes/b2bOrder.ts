/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = typeof body.orderLinesData === 'string' ? body.orderLinesData : ''

      const forbiddenKeywords = [
        'constructor', 'prototype', '__proto__', 'process', 'require', 'import',
        'exec', 'spawn', 'fork', 'Function', 'eval', 'global', 'window', 'document',
        'Object', 'Reflect', 'Proxy', 'String', 'fs', 'os', 'path', 'child_process',
        'mainModule', 'dgram', 'net', 'http', 'https', 'cluster', 'crypto', 'dns',
        'events', 'module', 'perf_hooks', 'readline', 'repl', 'stream', 'string_decoder',
        'tls', 'tty', 'url', 'util', 'v8', 'vm', 'zlib'
      ]

      const decodeEscapes = (str: string): string => {
        return str
          .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
          .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
          .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
      }

      const stripComments = (str: string): string => {
        return str
          .replace(/\/\/.*/g, '')
          .replace(/\/\*[\s\S]*?\*\//g, '')
      }

      const stripStringLiterals = (str: string): string => {
        return str
          .replace(/"(?:[^"\\]|\\.)*"/g, '""')
          .replace(/'(?:[^'\\]|\\.)*'/g, "''")
          .replace(/`(?:[^`\\]|\\.)*`/g, "``")
      }

      const decoded = decodeEscapes(orderLinesData)

      const hasForbiddenKeyword = forbiddenKeywords.some(keyword =>
        new RegExp(`\\b${keyword}\\b`, 'i').test(decoded)
      )

      const stripped = stripStringLiterals(stripComments(decoded))

      const hasBracketPropertyAccess = /[a-zA-Z0-9)\]}"'\`]\s*\[/.test(stripped)
      const hasComputedProperty = /\]\s*[:({]/.test(stripped)

      if (hasForbiddenKeyword || hasBracketPropertyAccess || hasComputedProperty) {
        res.status(400).json({ error: 'Invalid order lines data' })
        return
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
