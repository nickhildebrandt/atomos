// SPDX-License-Identifier: Apache-2.0
//
// From wayland-server 0.31.14's `global.rs` by Elinor Berger and the
// wayland-rs contributors, under the MIT licence (ATTRIBUTION.md); its
// `unsafe impl Send` and `Sync`, and its panic where a bind made no object,
// are gone: a bind answers with the receipt of the object taken.

//! How a global is bound: the [`GlobalDispatch`] of each interface and
//! data, through which the compositor makes or refuses the object a client
//! binds -- as a request's new object is made or refused, and answered by
//! the same receipt, [`Taken`], which only doing one of the two gives.

use std::marker::PhantomData;
use std::sync::Arc;

use crate::state::{ClientData, GlobalHandler, Handle};
use crate::{Client, ClientId, DataInit, DisplayHandle, GlobalId, New, ObjectId, Resource, Taken};

/// How the compositor's state, `State`, binds the globals of `I` whose data
/// is `GlobalData`.
pub trait GlobalDispatch<I: Resource, GlobalData, State = Self>: Sized {
    /// `resource`, the object `client` bound of the global of
    /// `global_data`, made or refused through `data_init`.
    fn bind(
        state: &mut State,
        display: &DisplayHandle,
        client: &Client,
        resource: New<I>,
        global_data: &GlobalData,
        data_init: &mut DataInit<'_, State>,
    ) -> Taken;

    /// Whether `client` is told of the global, and may bind it.
    fn can_view(_client: Client, _global_data: &GlobalData) -> bool {
        true
    }
}

/// A global's data, and the types it is bound by.
pub(crate) struct GlobalData<I, U, D> {
    data: U,
    // Of no value of either type: the data alone is held, and sent across
    // threads as it may be.
    types: PhantomData<fn() -> (I, D)>,
}

impl<I, U, D> GlobalData<I, U, D> {
    /// `data`, the data of a global of `I` bound by `D`.
    pub(crate) const fn new(data: U) -> Self {
        Self {
            data,
            types: PhantomData,
        }
    }
}

impl<I: Resource + 'static, U: Send + Sync + 'static, D: GlobalDispatch<I, U> + 'static>
    GlobalHandler<D> for GlobalData<I, U, D>
{
    fn can_view(&self, client: ClientId, data: &Arc<dyn ClientData>, _global: GlobalId) -> bool {
        let client = Client {
            id: client,
            data: Arc::clone(data),
        };
        <D as GlobalDispatch<I, U>>::can_view(client, &self.data)
    }

    fn bind(
        self: Arc<Self>,
        handle: &Handle,
        data: &mut D,
        client: ClientId,
        _global: GlobalId,
        object: ObjectId,
    ) {
        let display = DisplayHandle::from(handle.clone());
        // A client ended meanwhile binds nothing; an id reserved of the
        // global's interface reads back.
        let (Ok(peer), Ok(resource)) = (
            Client::from_id(&display, client),
            <I as Resource>::from_id(&display, object),
        ) else {
            return;
        };
        let mut init = DataInit::new(handle);
        let _taken = <D as GlobalDispatch<I, U>>::bind(
            data,
            &display,
            &peer,
            New::bound(resource),
            &self.data,
            &mut init,
        );
    }
}

/// `$dispatch_from`'s [`GlobalDispatch`] of `$interface` globals of
/// `$udata` handed to `$dispatch_to`'s.
#[macro_export]
macro_rules! delegate_global_dispatch {
    ($(@< $( $lt:tt $( : $clt:tt $(+ $dlt:tt )* )? ),+ >)? $dispatch_from:ty : [$interface: ty: $udata: ty] => $dispatch_to: ty) => {
        impl$(< $( $lt $( : $clt $(+ $dlt )* )? ),+ >)? $crate::GlobalDispatch<$interface, $udata> for $dispatch_from {
            fn bind(
                state: &mut Self,
                display: &$crate::DisplayHandle,
                client: &$crate::Client,
                resource: $crate::New<$interface>,
                global_data: &$udata,
                data_init: &mut $crate::DataInit<'_, Self>,
            ) -> $crate::Taken {
                <$dispatch_to as $crate::GlobalDispatch<$interface, $udata, Self>>::bind(state, display, client, resource, global_data, data_init)
            }

            fn can_view(client: $crate::Client, global_data: &$udata) -> bool {
                <$dispatch_to as $crate::GlobalDispatch<$interface, $udata, Self>>::can_view(client, global_data)
            }
        }
    };
}
