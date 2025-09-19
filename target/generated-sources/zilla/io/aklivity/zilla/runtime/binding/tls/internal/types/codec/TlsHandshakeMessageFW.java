// TODO: license
package io.aklivity.zilla.runtime.binding.tls.internal.types.codec;

import io.aklivity.zilla.runtime.binding.tls.internal.types.ArrayFW;
import io.aklivity.zilla.runtime.binding.tls.internal.types.Flyweight;
import java.nio.ByteOrder;
import org.agrona.DirectBuffer;
import org.agrona.MutableDirectBuffer;

public final class TlsHandshakeMessageFW extends Flyweight {
  public static final int FIELD_OFFSET_TYPE_AND_LENGTH = 0;

  private static final int FIELD_SIZE_TYPE_AND_LENGTH = 4;

  public int typeAndLength() {
    return buffer().getInt(offset() + FIELD_OFFSET_TYPE_AND_LENGTH, ByteOrder.BIG_ENDIAN);
  }

  @Override
  public TlsHandshakeMessageFW wrap(DirectBuffer buffer, int offset, int maxLimit) {
    super.wrap(buffer, offset, maxLimit);
    checkLimit(limit(), maxLimit);
    return this;
  }

  @Override
  public TlsHandshakeMessageFW tryWrap(DirectBuffer buffer, int offset, int maxLimit) {
    if (null == super.tryWrap(buffer, offset, maxLimit)) {
      return null;
    }
    if (limit() > maxLimit) {
      return null;
    }
    return this;
  }

  @Override
  public int limit() {
    return offset() + FIELD_OFFSET_TYPE_AND_LENGTH + FIELD_SIZE_TYPE_AND_LENGTH;
  }

  @Override
  public String toString() {
    return String.format("TLS_HANDSHAKE_MESSAGE [typeAndLength=%d]", typeAndLength());
  }

  public static final class Builder extends Flyweight.Builder<TlsHandshakeMessageFW> {
    private static final int INDEX_TYPE_AND_LENGTH = 0;

    private static final int FIELD_COUNT = 1;

    private int lastFieldSet = -1;

    public Builder() {
      super(new TlsHandshakeMessageFW());
    }

    public Builder typeAndLength(int value) {
      assert lastFieldSet == INDEX_TYPE_AND_LENGTH - 1;
      int newLimit = limit() + FIELD_SIZE_TYPE_AND_LENGTH;
      checkLimit(newLimit, maxLimit());
      buffer().putInt(limit(), value, ByteOrder.BIG_ENDIAN);
      lastFieldSet = INDEX_TYPE_AND_LENGTH;
      limit(newLimit);
      return this;
    }

    @Override
    public Builder wrap(MutableDirectBuffer buffer, int offset, int maxLimit) {
      super.wrap(buffer, offset, maxLimit);
      lastFieldSet = -1;
      limit(offset);
      return this;
    }

    @Override
    public Builder wrap(ArrayFW.Builder<?, ?, ?> array) {
      super.wrap(array);
      lastFieldSet = -1;
      return this;
    }

    @Override
    public Builder rewrap() {
      super.rewrap();
      return this;
    }

    @Override
    public Builder set(TlsHandshakeMessageFW value) {
      super.set(value);
      lastFieldSet = FIELD_COUNT - 1;
      return this;
    }

    @Override
    public TlsHandshakeMessageFW build() {
      assert lastFieldSet == FIELD_COUNT - 1;
      lastFieldSet = -1;
      return super.build();
    }
  }
}
