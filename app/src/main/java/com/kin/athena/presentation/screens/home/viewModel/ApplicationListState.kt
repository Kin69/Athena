/*
 * Copyright (C) 2025-2026 Vexzure
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package com.kin.athena.presentation.screens.home.viewModel

import com.kin.athena.domain.model.Application

sealed class ApplicationListState {
    /** Before the stored list has been read: one database read after start, behind the splash screen. */
    object Loading : ApplicationListState()

    /** Nothing stored yet (first start, or data cleared), or not all rows the list shows: the first scan is running. */
    object FirstScan : ApplicationListState()

    data class Success(
        val applications: List<Application>,
        val totalCount: Int,
        /** A package scan is running and may still add, remove or rename rows. */
        val isRefreshing: Boolean = false,
        /** The first scan is still adding rows to a list that was empty, see PackageScanner.fillingEmptyList. */
        val isFirstFill: Boolean = false
    ) : ApplicationListState()

    /** Nothing to show: the stored list cannot be read and the scan did not fix it. */
    data class Error(val message: String) : ApplicationListState()
}