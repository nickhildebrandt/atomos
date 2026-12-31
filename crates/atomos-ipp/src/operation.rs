// SPDX-License-Identifier: Apache-2.0

//! The operations a client of a printer asks for (RFC 8011 section 4),
//! each with the code a request carries.

use std::fmt;

/// An operation a client asks a printer for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// Print-Job: a job of one document, sent with the request.
    PrintJob,
    /// Validate-Job: whether a job of these attributes would be taken.
    ValidateJob,
    /// Create-Job: a job whose document follows, by Send-Document.
    CreateJob,
    /// Send-Document: the document of a job Create-Job made.
    SendDocument,
    /// Cancel-Job.
    CancelJob,
    /// Get-Job-Attributes: a job's state.
    GetJobAttributes,
    /// Get-Jobs: the jobs of the printer, or a person's.
    GetJobs,
    /// Get-Printer-Attributes: what the printer says of itself.
    GetPrinterAttributes,
}

impl Operation {
    /// Every operation, in the order of their codes.
    pub const ALL: [Self; 8] = [
        Self::PrintJob,
        Self::ValidateJob,
        Self::CreateJob,
        Self::SendDocument,
        Self::CancelJob,
        Self::GetJobAttributes,
        Self::GetJobs,
        Self::GetPrinterAttributes,
    ];

    /// Its code, as `operations-supported` lists it.
    #[must_use]
    pub fn code(self) -> u16 {
        match self {
            Self::PrintJob => 0x0002,
            Self::ValidateJob => 0x0004,
            Self::CreateJob => 0x0005,
            Self::SendDocument => 0x0006,
            Self::CancelJob => 0x0008,
            Self::GetJobAttributes => 0x0009,
            Self::GetJobs => 0x000A,
            Self::GetPrinterAttributes => 0x000B,
        }
    }

    /// The operation of `code`; none for one this client does not ask.
    #[must_use]
    pub fn of(code: u16) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|operation| operation.code() == code)
    }

    /// Its name, as RFC 8011 writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::PrintJob => "Print-Job",
            Self::ValidateJob => "Validate-Job",
            Self::CreateJob => "Create-Job",
            Self::SendDocument => "Send-Document",
            Self::CancelJob => "Cancel-Job",
            Self::GetJobAttributes => "Get-Job-Attributes",
            Self::GetJobs => "Get-Jobs",
            Self::GetPrinterAttributes => "Get-Printer-Attributes",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use super::Operation;

    #[test]
    fn every_operation_is_found_by_its_code_and_said_by_its_name() {
        for operation in Operation::ALL {
            assert_eq!(Operation::of(operation.code()), Some(operation));
            assert_eq!(operation.to_string(), operation.word());
        }
        assert_eq!(Operation::of(0x0003), None);
        assert_eq!(Operation::of(0x000D), None);
        let codes: Vec<u16> = Operation::ALL
            .iter()
            .map(|operation| operation.code())
            .collect();
        assert!(codes.is_sorted(), "{codes:?}");
        assert_eq!(Operation::PrintJob.word(), "Print-Job");
        assert_eq!(Operation::GetPrinterAttributes.code(), 0x000B);
    }
}
